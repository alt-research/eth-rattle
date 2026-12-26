// The tries after a block, made while its last transactions still run.
//
// Most blocks wait for one or two long transactions in the end, when all others have run ahead
// and the processors have little to do. What those others leave is known then, apart from what
// the block changes once more. So this makes the new tries from that. When the block has ended,
// only what turned out to be something else has to change in them, instead of all.
//
// Nothing of this has to be right. A trie's root says all that is in it, whatever the way there,
// and a commit that ends with another root than the block has does its work again without this.

use std::collections::BTreeMap;

use hashes::keccak256_many;
use trie::{Changes, NodeMap, Nodes, TrieError};

use crate::guesses::Guesses;
use crate::state::{State, encode_for_tries, encode_slot_for_tries};
use crate::{Address, Hash};

/// A trie that has been changed.
#[derive(Debug)]
pub(crate) struct Drafted {
    before: Hash,
    after: Hash,
    changes: BTreeMap<Vec<u8>, Vec<u8>>,
}

#[derive(Debug)]
pub struct Draft {
    pub(crate) storages: BTreeMap<Address, Drafted>,
    /// The trie of all accounts.
    pub(crate) top: Option<Drafted>,
    pub(crate) nodes: Vec<NodeMap>,
}

impl Drafted {
    /// What still has to change so that this trie is the one that `changes` make of the trie with
    /// the root `before`. Returns the root to begin with too.
    pub(crate) fn rest(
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
            let drafted = self.changes.get(key);
            found += drafted.is_some() as usize;
            if drafted != Some(value) {
                rest.push((key.clone(), value.clone()));
            }
        }
        if found < self.changes.len() {
            let keys: BTreeMap<&Vec<u8>, ()> = changes.iter().map(|(key, _)| (key, ())).collect();
            for key in self.changes.keys() {
                if !keys.contains_key(key) {
                    let value = nodes.get(before, key)?.unwrap_or_default();
                    rest.push((key.clone(), value));
                }
            }
        }
        // It isn't worth it if most of it is wrong.
        if rest.len() >= changes.len() {
            return Ok(None);
        }
        Ok(Some((self.after, rest)))
    }
}

/// Does all of `tries`, and adds the new nodes. The first of each is only a name.
fn change<T: Clone>(
    nodes: &Nodes,
    tries: Vec<(T, Hash, Changes)>,
    threads: usize,
    is_over: &(dyn Fn() -> bool + Sync),
    made: &mut Vec<NodeMap>,
) -> Vec<(T, Drafted)> {
    let changes = tries.iter().map(|(_, root, new)| (*root, new.clone()));
    let (roots, own) = nodes.draft_all(changes.collect(), threads, is_over);
    made.extend(own);
    let mut out = Vec::with_capacity(tries.len());
    for ((name, before, changes), after) in tries.into_iter().zip(roots) {
        if let Some(after) = after {
            let changes = changes.into_iter().collect();
            out.push((
                name,
                Drafted {
                    before,
                    after,
                    changes,
                },
            ));
        }
    }
    out
}

impl Draft {
    /// Makes the tries after a block with some threads. `state` is one that only reads, for the
    /// state before the block. Stops soon after `is_over` says so, with what it has.
    pub fn new(
        state: &mut State,
        guesses: &Guesses,
        threads: usize,
        is_over: &(dyn Fn() -> bool + Sync),
    ) -> Draft {
        let last = guesses.last();
        let mut accounts = last.accounts;
        for address in last.slots.keys() {
            if !accounts.contains_key(address) {
                if let Ok(Some(account)) = state.encoded_account(address) {
                    accounts.insert(*address, account);
                }
            }
        }
        let mut draft = Draft {
            storages: BTreeMap::new(),
            top: None,
            nodes: Vec::new(),
        };
        let mut tries = Vec::with_capacity(last.slots.len());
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
            tries.push((*address, account.storage_root, changes));
        }
        // What takes longest begins first.
        tries.sort_by_key(|(_, _, changes)| std::cmp::Reverse(changes.len()));
        let nodes = state.nodes();
        let drafted = change(nodes, tries, threads, is_over, &mut draft.nodes);
        draft.storages = drafted.into_iter().collect();
        if is_over() {
            return draft;
        }

        let addresses: Vec<&[u8]> = accounts.keys().map(|address| &address[..]).collect();
        let hashes = keccak256_many(&addresses);
        let mut changes = Vec::with_capacity(accounts.len());
        for (hash, (address, account)) in hashes.iter().zip(&accounts) {
            let mut account = account.clone();
            if last.slots.contains_key(address) {
                match draft.storages.get(address) {
                    Some(drafted) => account.storage_root = drafted.after,
                    None => continue,
                }
            }
            changes.push((hash.to_vec(), encode_for_tries(&account)));
        }
        let top = vec![((), state.root(), changes)];
        let nodes = state.nodes();
        let mut top = change(nodes, top, threads, is_over, &mut draft.nodes);
        draft.top = top.pop().map(|(_, drafted)| drafted);
        draft
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use u256::U256;

    use super::*;
    use crate::guesses::Changed;
    use crate::state::Encoded;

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
        for _ in 0..next(seed) % 12 {
            let balance = number(1 + next(seed) % 1000);
            balances.push((address(next(seed) % 40), balance));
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
            let mut account = found.unwrap_or_else(Encoded::new);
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
        let mut used = 0;
        for round in 0..120 {
            let block = some_block(&mut seed);
            let mistakes = [0, 3, 20, 100][round % 4];
            let draft = {
                let mut reader = helped.share().unwrap();
                let guesses = guess(&mut reader, &block, &mut seed, mistakes);
                let calls = std::sync::atomic::AtomicU64::new(0);
                let most = if round % 7 == 6 { 3 } else { u64::MAX };
                let is_over = || calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed) >= most;
                Draft::new(&mut reader, &guesses, 4, &is_over)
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
