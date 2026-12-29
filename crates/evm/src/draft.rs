// The tries after a block, made while its last transactions still run.
//
// Most blocks wait for one or two long transactions in the end, when all others have run ahead
// and the processors have little to do. What those others leave is known then, apart from what
// the block changes once more. So this makes the new tries from that, and again whenever a
// transaction leaves something else. When the block has ended, only what is different has to
// change in them, instead of all.
//
// Nothing of this has to be right. A trie's root says all that is in it, whatever the way there,
// and a commit that ends with another root than the block has does its work again without this.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use hashes::keccak256_many;
use trie::{Changes, Drafter, IsOver, Nodes, TrieError};

use crate::guesses::Guesses;
use crate::state::{Encoded, State, encode_for_tries, encode_slot_for_tries};
use crate::ways::Ways;
use crate::{Address, Hash};

/// A trie that has been changed.
#[derive(Debug)]
pub(crate) struct Ahead {
    before: Hash,
    after: Hash,
    changes: BTreeMap<Vec<u8>, Vec<u8>>,
}

/// The tries that differ from those before the block, and the nodes that they need.
#[derive(Debug)]
pub struct Draft {
    pub(crate) storages: BTreeMap<Address, Arc<Ahead>>,
    /// The trie of all accounts.
    pub(crate) top: Option<Arc<Ahead>>,
    pub(crate) nodes: trie::Drafted,
}

impl Ahead {
    /// Where to begin with some changes of a trie, and what of them is left to do then.
    pub(crate) fn begin(
        &self,
        root: Hash,
        changes: Changes,
        nodes: &mut Nodes,
    ) -> Result<(Hash, Changes), TrieError> {
        let rest = self.rest(&root, &changes, nodes)?;
        Ok(rest.unwrap_or((root, changes)))
    }

    /// What still has to change so that this trie is the one that `changes` make of the trie with
    /// the root `before`. Returns the root to begin with too.
    fn rest(
        &self,
        before: &Hash,
        changes: &Changes,
        nodes: &mut Nodes,
    ) -> Result<Option<(Hash, Changes)>, TrieError> {
        if self.before != *before {
            return Ok(None);
        }
        let mut rest = Vec::new();
        let mut found = 0;
        for (key, value) in changes {
            let ahead = self.changes.get(key);
            found += usize::from(ahead.is_some());
            if ahead != Some(value) {
                rest.push((key.clone(), value.clone()));
            }
        }
        if found < self.changes.len() {
            let keys: BTreeSet<&Vec<u8>> = changes.iter().map(|(key, _)| key).collect();
            for key in self.changes.keys() {
                if !keys.contains(key) {
                    let value = nodes.get(before, key)?.unwrap_or_default();
                    rest.push((key.clone(), value));
                }
            }
        }
        // It isn't worth it if most of it is wrong.
        if !changes.is_empty() && rest.len() >= changes.len() {
            return Ok(None);
        }
        Ok(Some((self.after, rest)))
    }
}

/// Makes drafts, each from the last one.
#[derive(Debug)]
pub struct Drafting {
    /// One that only reads, as of the last commit.
    state: State,
    drafter: Drafter,
    storages: BTreeMap<Address, Arc<Ahead>>,
    top: Option<Arc<Ahead>>,
    /// Accounts whose slots change, without any other change that is known.
    accounts: BTreeMap<Address, Option<Encoded>>,
}

/// A trie to change. The first of it is only a name.
type Wanted<T> = (T, Hash, Changes, Option<Arc<Ahead>>);

impl Drafting {
    pub fn new(mut state: State) -> Drafting {
        Drafting {
            drafter: Drafter::new(state.nodes()),
            state,
            storages: BTreeMap::new(),
            top: None,
            accounts: BTreeMap::new(),
        }
    }

    /// Learns where the storages are from those that go the ways.
    pub fn learn(&mut self, ways: &Ways) {
        self.drafter.nodes().add_roots(ways.roots());
    }

    /// Makes the tries after all that the transactions have left so far, with some threads.
    /// Tells what it has whenever a part is done. Stops soon after `is_over` says so.
    pub fn go_on(
        &mut self,
        guesses: &Guesses,
        threads: usize,
        is_over: &IsOver<'_>,
        tell: &dyn Fn(Draft),
    ) {
        let last = guesses.last();
        let mut accounts = last.accounts;
        for address in last.slots.keys() {
            if accounts.contains_key(address) {
                continue;
            }
            if !self.accounts.contains_key(address) {
                let found = self.state.encoded_account(address).ok().flatten();
                self.accounts.insert(*address, found);
            }
            if let Some(Some(account)) = self.accounts.get(address) {
                accounts.insert(*address, account.clone());
            }
        }
        let mut wanted = Vec::with_capacity(last.slots.len());
        for (address, slots) in &last.slots {
            let Some(account) = accounts.get(address) else {
                continue;
            };
            let keys: Vec<[u8; 32]> = slots.iter().map(|(key, _)| key.to_be_bytes()).collect();
            let keys: Vec<&[u8]> = keys.iter().map(|key| &key[..]).collect();
            let hashes = keccak256_many(&keys);
            let mut changes = Vec::with_capacity(slots.len());
            for (hash, (_, value)) in hashes.iter().zip(slots) {
                changes.push((hash.to_vec(), encode_slot_for_tries(value)));
            }
            let old = self.storages.remove(address);
            wanted.push((*address, account.storage_root, changes, old));
        }
        // What takes longest begins first.
        wanted.sort_by_key(|(_, _, changes, _)| std::cmp::Reverse(changes.len()));
        self.storages = self.change(wanted, threads, is_over).into_iter().collect();
        if is_over() {
            return;
        }
        // The storages are most of the work, so they help without the rest too.
        if let Some(draft) = self.draft() {
            tell(draft);
        }

        let addresses: Vec<&[u8]> = accounts.keys().map(|address| &address[..]).collect();
        let hashes = keccak256_many(&addresses);
        let mut changes = Vec::with_capacity(accounts.len());
        for (hash, (address, account)) in hashes.iter().zip(&accounts) {
            let mut account = account.clone();
            if last.slots.contains_key(address) {
                match self.storages.get(address) {
                    Some(ahead) => account.storage_root = ahead.after,
                    None => continue,
                }
            }
            changes.push((hash.to_vec(), encode_for_tries(&account)));
        }
        let top = vec![((), self.state.root(), changes, self.top.take())];
        self.top = self.change(top, threads, is_over).pop().map(|(_, top)| top);
        if let Some(draft) = self.draft().filter(|_| !is_over()) {
            tell(draft);
        }
    }

    /// Does all changes, each from what the trie was the last time. One that this hasn't come to
    /// stays as it was then.
    fn change<T>(
        &mut self,
        wanted: Vec<Wanted<T>>,
        threads: usize,
        is_over: &IsOver<'_>,
    ) -> Vec<(T, Arc<Ahead>)> {
        let mut out = Vec::with_capacity(wanted.len());
        let (mut tries, mut names) = (Vec::new(), Vec::new());
        for (name, before, changes, old) in wanted {
            let rest = old.as_ref().map(|old| {
                let rest = old.rest(&before, &changes, self.drafter.nodes());
                rest.ok().flatten()
            });
            match (rest.flatten(), old) {
                (Some((_, rest)), Some(old)) if rest.is_empty() => out.push((name, old)),
                (rest, old) => {
                    tries.push(rest.unwrap_or_else(|| (before, changes.clone())));
                    names.push((name, before, changes, old));
                }
            }
        }
        let roots = self.drafter.change(tries, threads, is_over);
        for ((name, before, changes, old), after) in names.into_iter().zip(roots) {
            let new = after.map(|after| {
                let changes = changes.into_iter().collect();
                Arc::new(Ahead {
                    before,
                    after,
                    changes,
                })
            });
            if let Some(ahead) = new.or(old) {
                out.push((name, ahead));
            }
        }
        out
    }

    /// What it has so far. It goes on with a copy.
    pub fn draft(&self) -> Option<Draft> {
        Some(Draft {
            storages: self.storages.clone(),
            top: self.top.clone(),
            nodes: self.drafter.made()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use threads::Crew;
    use u256::U256;

    use super::*;
    use crate::guesses::Changed;

    fn next(seed: &mut u64) -> u64 {
        *seed ^= *seed << 13;
        *seed ^= *seed >> 7;
        *seed ^= *seed << 17;
        *seed
    }

    fn number(number: u64) -> U256 {
        U256::from_u64(number)
    }

    fn address(index: u64) -> Address {
        let mut address = [0; 20];
        address[19] = index as u8;
        address
    }

    /// A block's changes: slots and balances of some accounts.
    type Block = (Vec<(Address, U256, U256)>, Vec<(Address, U256)>);

    fn some_block(seed: &mut u64) -> Block {
        let mut slots = Vec::new();
        for _ in 0..next(seed) % 200 {
            // Most of them belong to one account, so that several threads share its trie. A
            // third of the values are zero, which takes slots away.
            let owner = address(std::cmp::min(next(seed) % 12, 4));
            let value = (next(seed) % 9).saturating_sub(3);
            slots.push((owner, number(next(seed) % 300), number(value)));
        }
        let mut balances = Vec::new();
        for _ in 0..next(seed) % 80 {
            let balance = number(1 + next(seed) % 1000);
            balances.push((address(next(seed) % 140), balance));
        }
        (slots, balances)
    }

    fn apply(state: &mut State, block: &Block) {
        for (address, key, value) in &block.0 {
            state.set_nonce(address, 1);
            state.set_slot(address, *key, *value);
        }
        for (address, balance) in &block.1 {
            state.set_balance(address, *balance);
        }
    }

    /// What a transaction that does all of a block would have noted, but for some mistakes.
    fn guess(state: &mut State, block: &Block, seed: &mut u64, mistakes: u64) -> Guesses {
        let guesses = Guesses::new();
        let mut accounts = BTreeMap::new();
        let mut owners: BTreeSet<Address> = BTreeSet::new();
        let mut slots = Vec::new();
        for (address, key, value) in &block.0 {
            owners.insert(*address);
            match next(seed) % 100 {
                roll if roll < mistakes => {}
                roll if roll < 2 * mistakes => slots.push((*address, *key, number(77))),
                _ => slots.push((*address, *key, *value)),
            }
            if next(seed) % 100 < mistakes {
                slots.push((*address, number(1000 + next(seed) % 50), number(5)));
            }
        }
        for (index, slot) in slots.into_iter().enumerate() {
            guesses.replace(index, &Vec::new(), &vec![slot]);
        }
        for (address, balance) in &block.1 {
            if next(seed) % 100 >= mistakes {
                accounts.insert(*address, *balance);
            }
        }
        let mut changed = Vec::new();
        let all: BTreeSet<Address> = owners.iter().chain(accounts.keys()).copied().collect();
        for address in all {
            let found = state.encoded_account(&address).unwrap();
            let mut account = found.unwrap_or_default();
            let had = account.balance;
            if owners.contains(&address) {
                account.nonce = 1;
            }
            if let Some(balance) = accounts.get(&address) {
                account.balance = *balance;
            }
            changed.push(Changed {
                address,
                added: account.balance.wrapping_sub(&had),
                account,
                has_nonce: true,
            });
        }
        guesses.note_accounts(0, Vec::new(), changed);
        guesses
    }

    /// A commit has to give the same root with a draft as without, whether the draft is right,
    /// partly wrong, unfinished, or for another block, and the state has to go on from there.
    #[test]
    fn commits_the_same_from_a_draft() {
        let mut seed = 99;
        let mut alone = State::new();
        let mut helped = State::new();
        helped.set_crew(&Arc::new(Crew::new()));
        let mut used = 0;
        for round in 0..120 {
            let block = some_block(&mut seed);
            let mistakes = [0, 3, 20, 100][round % 4];
            let draft = {
                let mut reader = helped.share().unwrap();
                let first = guess(&mut reader, &block, &mut seed, 10);
                let last = guess(&mut reader, &block, &mut seed, mistakes);
                let mut drafting = Drafting::new(reader);
                if round % 3 > 0 {
                    drafting.go_on(&first, 4, &|| false, &|_| {});
                }
                let calls = AtomicU64::new(0);
                let most = if round % 7 == 6 { 3 } else { u64::MAX };
                let is_over = || calls.fetch_add(1, Ordering::Relaxed) >= most;
                drafting.go_on(&last, 4, &is_over, &|_| {});
                drafting.draft().unwrap()
            };
            apply(&mut alone, &block);
            apply(&mut helped, &block);
            let wanted = alone.commit().unwrap();
            if mistakes == 0 && round % 7 != 6 {
                // Nothing is left to do then.
                let top = draft.top.as_ref().unwrap();
                assert_eq!(top.after, wanted);
                used += 1;
            }
            // Somebody who expects another root makes the tries without the draft.
            let expected = if round % 5 == 4 { [9; 32] } else { wanted };
            assert_eq!(helped.commit_from(Some((draft, expected))), Ok(wanted));
            if round % 5 == 1 {
                helped.settle();
            }
            for index in 0..5 {
                for key in 0..300 {
                    let (address, key) = (address(index), number(key));
                    assert_eq!(helped.slot(&address, &key), alone.slot(&address, &key));
                }
            }
        }
        assert!(used > 20);
    }
}
