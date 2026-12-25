// What a block's access list (EIP-7928) says before the block runs, so that its
// transactions can run at the same time: what each account holds before each part.
//
// Nothing here has to be right. Whoever uses it has to compare the list with what the parts
// then really do. If it is the same, then the first part began with the right values, so it
// has left the right ones for the second, and so on.
//
// The list doesn't say what the state holds before the block. Whichever thread first needs
// some of that reads it for all.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use hashes::keccak256;
use trie::{EMPTY_ROOT, Nodes, TrieError};
use u256::U256;

use crate::accesses::{Accesses, Touched, last_before};
use crate::state::{
    Code, EMPTY_CODE_HASH, Encoded, Shelf, State, read_account, read_code, read_slot,
};
use crate::ways::{go_to_account, go_to_slot};
use crate::{Address, Hash};

/// The root of the storage of an account in a plan, which has the slots.
pub(crate) const PLANNED_ROOT: Hash = [0xff; 32];
/// How many slots a thread reads ahead at a time.
const SLOTS_AT_ONCE: usize = 16;
/// How many bytes of code are read ahead. A list can name far more than its block can run.
const MOST_CODE_AHEAD: usize = 16 << 20;

/// An account in a plan.
#[derive(Debug, Default)]
struct Planned {
    /// As it is in the state before the block, once somebody has read that.
    before: OnceLock<Option<Encoded>>,
    slots: BTreeMap<U256, PlannedSlot>,
    balances: Vec<(u64, U256)>,
    nonces: Vec<(u64, u64)>,
    /// The hash of each new code.
    codes: Vec<(u64, Hash)>,
}

#[derive(Debug, Default)]
struct PlannedSlot {
    before: OnceLock<U256>,
    changes: Vec<(u64, U256)>,
}

/// What the accounts hold before each part of a block.
#[derive(Debug, Default)]
pub struct Plan {
    accounts: BTreeMap<Address, Planned>,
    /// The code that the block adds, and what was in memory already.
    codes: Shelf,
    shelf: Arc<Shelf>,
    /// The code that has come from the disk since.
    loaded: Mutex<Shelf>,
    loaded_size: AtomicUsize,
    is_unusual: AtomicBool,
    pieces: Vec<Piece>,
    /// What changes, if reading it doesn't bring the nodes that the next root needs.
    ways: Vec<Piece>,
}

/// Some of what a plan reads ahead: an account with some of its slots, from this one on.
#[derive(Clone, Copy, Debug)]
struct Piece {
    address: Address,
    first: Option<U256>,
}

impl Planned {
    /// The account before the block, in the state with this root.
    fn first(
        &self,
        address: &Address,
        nodes: &mut Nodes,
        root: &Hash,
        is_unusual: &AtomicBool,
    ) -> Result<&Option<Encoded>, TrieError> {
        if let Some(before) = self.before.get() {
            return Ok(before);
        }
        let before = read_account(nodes, root, address)?;
        if !is_usual(&before) {
            is_unusual.store(true, Ordering::Relaxed);
        }
        Ok(self.before.get_or_init(|| before))
    }
}

/// An empty account and one with nothing but storage can go away without a word about it in
/// the list.
fn is_usual(before: &Option<Encoded>) -> bool {
    match before {
        Some(account) => {
            let has_code = account.code_hash != EMPTY_CODE_HASH;
            let has_slots = account.storage_root != EMPTY_ROOT;
            account.nonce != 0 || has_code || (!account.balance.is_zero() && !has_slots)
        }
        None => true,
    }
}

pub(crate) fn storage_root(account: &Option<Encoded>) -> Hash {
    match account {
        Some(account) => account.storage_root,
        None => EMPTY_ROOT,
    }
}

impl Plan {
    /// Starts with what the list says, and with the code that the state has in memory.
    pub fn new(list: &Accesses, state: &mut State) -> Plan {
        let mut plan = Plan {
            shelf: state.shelve(),
            ..Plan::default()
        };
        let has_ways = state.has_disk() && state.flat().is_some();
        for (address, touched) in &list.accounts {
            let mut planned = Planned {
                balances: touched.balances.clone(),
                nonces: touched.nonces.clone(),
                ..Planned::default()
            };
            let address = *address;
            if touched.slots.is_empty() {
                plan.pieces.push(Piece {
                    address,
                    first: None,
                });
            }
            for (index, (key, changes)) in touched.slots.iter().enumerate() {
                if index % SLOTS_AT_ONCE == 0 {
                    plan.pieces.push(Piece {
                        address,
                        first: Some(*key),
                    });
                }
                let slot = PlannedSlot {
                    before: OnceLock::new(),
                    changes: changes.clone(),
                };
                planned.slots.insert(*key, slot);
            }
            if has_ways {
                plan.add_ways(&address, touched);
            }
            for (part, bytes) in &touched.codes {
                let hash = keccak256(bytes);
                let code = Arc::new(Code::new(bytes.clone(), hash));
                plan.codes.insert(hash, code);
                planned.codes.push((*part, hash));
            }
            plan.accounts.insert(address, planned);
        }
        plan
    }

    /// Adds the ways to what changes.
    fn add_ways(&mut self, address: &Address, touched: &Touched) {
        let changed = touched.slots.iter().filter(|(_, new)| !new.is_empty());
        let mut count = 0;
        for (key, _) in changed.step_by(SLOTS_AT_ONCE) {
            count += 1;
            self.ways.push(Piece {
                address: *address,
                first: Some(*key),
            });
        }
        let has_more = !touched.balances.is_empty() || !touched.nonces.is_empty();
        if count == 0 && (has_more || !touched.codes.is_empty()) {
            self.ways.push(Piece {
                address: *address,
                first: None,
            });
        }
    }

    /// In how many pieces to read what the block needs of the state before it, and what the
    /// root after it needs.
    pub fn pieces(&self) -> usize {
        self.pieces.len() + self.ways.len()
    }

    /// Reads the nodes on the way to some of what changes.
    fn go(&self, piece: &Piece, nodes: &mut Nodes, root: &Hash) -> Result<(), TrieError> {
        let storage = go_to_account(nodes, root, &keccak256(&piece.address))?;
        let (Some(planned), Some(first)) = (self.accounts.get(&piece.address), piece.first) else {
            return Ok(());
        };
        let slots = planned.slots.range(first..);
        let changed = slots.filter(|(_, slot)| !slot.changes.is_empty());
        for (key, _) in changed.take(SLOTS_AT_ONCE) {
            go_to_slot(nodes, &storage, key)?;
        }
        Ok(())
    }

    /// Reads a piece of the state with this root, and the account's code.
    pub(crate) fn read(
        &self,
        piece: usize,
        nodes: &mut Nodes,
        root: &Hash,
    ) -> Result<(), TrieError> {
        let Some(piece) = self.pieces.get(piece) else {
            return match self.ways.get(piece - self.pieces.len()) {
                Some(way) => self.go(way, nodes, root),
                None => Ok(()),
            };
        };
        let Some(planned) = self.accounts.get(&piece.address) else {
            return Ok(());
        };
        let before = planned.first(&piece.address, nodes, root, &self.is_unusual)?;
        let storage = storage_root(before);
        if let Some(first) = piece.first {
            for (key, slot) in planned.slots.range(first..).take(SLOTS_AT_ONCE) {
                if slot.before.get().is_none() {
                    let value = read_slot(nodes, root, &piece.address, &storage, key)?;
                    slot.before.get_or_init(|| value);
                }
            }
        }
        if let Some(account) = before {
            let hash = &account.code_hash;
            if *hash != EMPTY_CODE_HASH
                && self.held_code(hash).is_none()
                && self.loaded_size.load(Ordering::Relaxed) < MOST_CODE_AHEAD
            {
                // If it isn't there, whoever really needs it finds that out.
                let _ = self.load_code(hash, nodes);
            }
        }
        Ok(())
    }

    /// Whether the block can't go by a plan, as far as somebody has read what it needs.
    pub fn is_unusual(&self) -> bool {
        self.is_unusual.load(Ordering::Relaxed)
    }

    fn held_code(&self, hash: &Hash) -> Option<Arc<Code>> {
        if let Some(code) = self.codes.get(hash).or_else(|| self.shelf.get(hash)) {
            return Some(Arc::clone(code));
        }
        self.loaded.lock().ok()?.get(hash).cloned()
    }

    /// The code with this hash, from the disk if nobody has it yet.
    pub(crate) fn load_code(&self, hash: &Hash, nodes: &Nodes) -> Result<Arc<Code>, TrieError> {
        if let Some(code) = self.held_code(hash) {
            return Ok(code);
        }
        let code = Arc::new(Code::new(read_code(nodes, hash)?, *hash));
        self.loaded_size
            .fetch_add(code.bytes.len(), Ordering::Relaxed);
        if let Ok(mut loaded) = self.loaded.lock() {
            loaded.insert(*hash, Arc::clone(&code));
        }
        Ok(code)
    }

    /// The codes that have come from the disk.
    pub fn take_loaded(&self) -> Vec<Arc<Code>> {
        match self.loaded.lock() {
            Ok(mut loaded) => std::mem::take(&mut *loaded).into_values().collect(),
            Err(_) => Vec::new(),
        }
    }

    /// The account before the block, or nothing if it isn't in the plan.
    pub(crate) fn first(
        &self,
        address: &Address,
        nodes: &mut Nodes,
        root: &Hash,
    ) -> Result<Option<&Option<Encoded>>, TrieError> {
        match self.accounts.get(address) {
            Some(planned) => planned
                .first(address, nodes, root, &self.is_unusual)
                .map(Some),
            None => Ok(None),
        }
    }

    /// The same, or nothing if nobody has read that.
    pub(crate) fn read_account(&self, address: &Address) -> Option<&Option<Encoded>> {
        self.accounts.get(address)?.before.get()
    }

    /// The same for a slot in the storage with this root.
    pub(crate) fn read_slot(&self, address: &Address, root: &Hash, key: &U256) -> Option<U256> {
        let planned = self.accounts.get(address)?;
        match planned.before.get()? {
            Some(before) if before.storage_root == *root => {
                planned.slots.get(key)?.before.get().copied()
            }
            _ => None,
        }
    }

    /// The account before a part, or nothing if it isn't in the plan. It can also be there
    /// and say that the account doesn't exist.
    pub(crate) fn account(
        &self,
        address: &Address,
        part: u64,
        nodes: &mut Nodes,
        root: &Hash,
    ) -> Result<Option<Option<Encoded>>, TrieError> {
        let Some(planned) = self.accounts.get(address) else {
            return Ok(None);
        };
        let mut account = match planned.first(address, nodes, root, &self.is_unusual)? {
            Some(before) => before.clone(),
            None => Encoded::new(),
        };
        account.storage_root = PLANNED_ROOT;
        if let Some(balance) = last_before(&planned.balances, part) {
            account.balance = *balance;
        }
        if let Some(nonce) = last_before(&planned.nonces, part) {
            account.nonce = *nonce;
        }
        if let Some(hash) = last_before(&planned.codes, part) {
            account.code_hash = *hash;
        }
        // An empty account goes away once something touches it, and none was there before.
        let is_empty =
            account.nonce == 0 && account.balance.is_zero() && account.code_hash == EMPTY_CODE_HASH;
        Ok(Some(if is_empty { None } else { Some(account) }))
    }

    /// The slot before a part, or nothing if it isn't in the plan.
    pub(crate) fn slot(
        &self,
        address: &Address,
        key: &U256,
        part: u64,
        nodes: &mut Nodes,
        root: &Hash,
    ) -> Result<Option<U256>, TrieError> {
        let Some(planned) = self.accounts.get(address) else {
            return Ok(None);
        };
        let Some(slot) = planned.slots.get(key) else {
            return Ok(None);
        };
        if let Some(value) = last_before(&slot.changes, part) {
            return Ok(Some(*value));
        }
        if let Some(value) = slot.before.get() {
            return Ok(Some(*value));
        }
        let before = planned.first(address, nodes, root, &self.is_unusual)?;
        let value = read_slot(nodes, root, address, &storage_root(before), key)?;
        Ok(Some(*slot.before.get_or_init(|| value)))
    }
}
