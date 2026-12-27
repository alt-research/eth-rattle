// Reading the nodes that the next root needs while the block still runs.
//
// With a flat state, whoever reads an account or a slot doesn't go through the tries. But the
// root after the block needs all nodes on the way to whatever has changed, and would wait for the
// disk for one after another. So as soon as something writes an account or a slot, another thread
// goes the way to it, and then the nodes are in memory when the block ends.
//
// Nothing that these threads do counts. If they have gone a way for nothing, since the write was
// undone, that has only cost time. The idea is from Geth and ethrex.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Condvar, Mutex};

use hashes::keccak256;
use threads::Sleepers;
use trie::{EMPTY_ROOT, Nodes, Roots, TrieError};
use u256::U256;

use crate::state::read_account_in_tries;
use crate::{Address, Hash};

/// How many ways a block gets at most.
const MOST_WAYS: usize = 1 << 17;
/// How many may be left when others go on with what has been read.
const MOST_LEFT: usize = 8;

/// To an account, or to one of its slots.
pub type Way = (Address, Option<U256>);

/// The ways that threads still have to go for a block.
#[derive(Debug, Default)]
pub struct Ways {
    all: Mutex<Waiting>,
    has_more: Condvar,
    /// Whether nobody goes any way.
    is_done: Condvar,
    /// Where the roots of the storages are that they have seen.
    roots: Mutex<Roots>,
}

#[derive(Debug, Default)]
struct Waiting {
    /// Those that nobody has taken yet, and all that there were.
    ways: Vec<Way>,
    before: BTreeSet<Way>,
    /// How many are being gone.
    under_way: usize,
    is_over: bool,
    sleepers: Sleepers,
}

/// Somebody goes a way until this is dropped.
struct Going<'a>(&'a Ways);

impl Drop for Going<'_> {
    fn drop(&mut self) {
        if let Ok(mut all) = self.0.all.lock() {
            all.under_way -= 1;
            if all.under_way == 0 && all.ways.is_empty() {
                self.0.is_done.notify_all();
            }
        }
    }
}

impl Ways {
    pub fn new() -> Ways {
        Ways::default()
    }

    pub(crate) fn add(&self, way: Way) {
        let Ok(mut all) = self.all.lock() else {
            return;
        };
        if all.is_over || all.before.len() >= MOST_WAYS || !all.before.insert(way) {
            return;
        }
        all.ways.push(way);
        let wakes = all.sleepers.needs_waking();
        drop(all);
        if wakes {
            self.has_more.notify_one();
        }
    }

    /// Waits for the next one. Gives nothing once there will be no more.
    pub fn next(&self) -> Option<Way> {
        self.take().map(|(way, _)| way)
    }

    /// The same, and it counts as under way until the second value is dropped.
    fn take(&self) -> Option<(Way, Going<'_>)> {
        let mut all = self.all.lock().ok()?;
        loop {
            if let Some(way) = all.ways.pop() {
                all.under_way += 1;
                let wakes = !all.ways.is_empty() && all.sleepers.needs_waking();
                drop(all);
                if wakes {
                    self.has_more.notify_one();
                }
                return Some((way, Going(self)));
            }
            if all.is_over {
                return None;
            }
            all.sleepers.sleeps();
            all = self.has_more.wait(all).ok()?;
            all.sleepers.has_come();
        }
    }

    /// Says that no more will come. If the root isn't needed, those that are left are dropped.
    pub fn end(&self, needs_root: bool) {
        if let Ok(mut all) = self.all.lock() {
            all.is_over = true;
            if !needs_root {
                all.ways.clear();
            }
        }
        self.has_more.notify_all();
    }

    /// Waits until all ways that there were have been gone.
    fn wait(&self) {
        let Ok(mut all) = self.all.lock() else {
            return;
        };
        while all.under_way > 0 || !all.ways.is_empty() {
            all = match self.is_done.wait(all) {
                Ok(all) => all,
                Err(_) => return,
            };
        }
    }

    /// Whether nearly all ways that there are have been gone.
    pub fn is_quiet(&self) -> bool {
        let is_quiet = |all: &Waiting| all.ways.is_empty() && all.under_way <= MOST_LEFT;
        self.all.lock().is_ok_and(|all| is_quiet(&all))
    }

    /// Where the roots of some storages are.
    pub(crate) fn roots(&self) -> Roots {
        self.roots
            .lock()
            .map_or_else(|_| Roots::default(), |roots| roots.clone())
    }
}

/// Goes these ways for one thread, in the state with one root.
#[derive(Debug)]
pub struct Walker {
    nodes: Nodes,
    root: Hash,
    /// The roots of the storages that it has seen.
    storages: BTreeMap<Address, Hash>,
}

impl Walker {
    pub(crate) fn new(nodes: Nodes, root: Hash) -> Walker {
        Walker {
            nodes,
            root,
            storages: BTreeMap::new(),
        }
    }

    /// Helps with the last ways, and waits for those of others. So this ends even if no other
    /// thread has begun.
    pub(crate) fn end(self, ways: &Ways) {
        ways.end(true);
        self.work(ways);
        ways.wait();
    }

    /// Goes all ways that come, until there will be no more.
    pub fn work(mut self, ways: &Ways) {
        while let Some(((address, key), _going)) = ways.take() {
            let is_known = self.storages.contains_key(&address);
            // If that fails, whoever needs the nodes finds out.
            let _ = self.go(&address, key.as_ref());
            if let (false, Some(root)) = (is_known, self.storages.get(&address)) {
                let place = self.nodes.place_of_root(root);
                if let Ok(mut roots) = ways.roots.lock() {
                    roots.add(place);
                }
            }
        }
    }

    fn go(&mut self, address: &Address, key: Option<&U256>) -> Result<(), TrieError> {
        let storage = match self.storages.get(address) {
            Some(storage) => *storage,
            None => {
                let hash = keccak256(address);
                let storage = go_to_account(&mut self.nodes, &self.root, &hash)?;
                self.storages.insert(*address, storage);
                storage
            }
        };
        match key {
            Some(key) => go_to_slot(&mut self.nodes, &storage, key),
            None => Ok(()),
        }
    }
}

/// Goes through the tries to an account, and returns the root of its storage.
pub(crate) fn go_to_account(
    nodes: &mut Nodes,
    root: &Hash,
    address: &Hash,
) -> Result<Hash, TrieError> {
    let account = read_account_in_tries(nodes, root, address)?;
    Ok(account.map_or(EMPTY_ROOT, |account| account.storage_root))
}

/// The same to a slot of the storage with this root.
pub(crate) fn go_to_slot(nodes: &mut Nodes, storage: &Hash, key: &U256) -> Result<(), TrieError> {
    if *storage != EMPTY_ROOT {
        nodes.get(storage, &keccak256(&key.to_be_bytes()))?;
    }
    Ok(())
}
