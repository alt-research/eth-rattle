// What a block's access list (EIP-7928) says before the block runs, so that its
// transactions can run at the same time: what each account holds before each part.
//
// Nothing here has to be right. Whoever uses it has to compare the list with what the parts
// then really do. If it is the same, then the first part began with the right values, so it
// has left the right ones for the second, and so on.

use std::collections::BTreeMap;
use std::sync::Arc;

use hashes::keccak256;
use trie::{EMPTY_ROOT, Nodes, TrieError};
use u256::U256;

use crate::accesses::{Accesses, Touched, last_before};
use crate::state::{Code, EMPTY_CODE_HASH, Encoded, State, read_account, read_code, read_slot};
use crate::{Address, Hash};

/// The root of the storage of an account in a plan, which has the slots.
pub(crate) const PLANNED_ROOT: Hash = [0xff; 32];

/// An account in a plan.
#[derive(Clone, Debug, Default)]
struct Planned {
    /// As it is in the state before the block, once somebody has read that.
    before: Option<Encoded>,
    is_read: bool,
    slots: BTreeMap<U256, U256>,
    changes: Touched,
    /// The hash of each new code.
    codes: Vec<(u64, Hash)>,
}

/// What the accounts hold before each part of a block.
#[derive(Clone, Debug, Default)]
pub struct Plan {
    accounts: BTreeMap<Address, Planned>,
    /// Code that is in memory already.
    pub(crate) codes: BTreeMap<Hash, Arc<Code>>,
}

/// Reads the state before a block, for one thread.
pub struct Lookup {
    nodes: Nodes,
    root: Hash,
}

impl Lookup {
    pub(crate) fn new(nodes: Nodes, root: Hash) -> Lookup {
        Lookup { nodes, root }
    }

    pub fn account(&mut self, address: &Address) -> Result<Option<Encoded>, TrieError> {
        read_account(&mut self.nodes, &self.root, address)
    }

    /// The slots of an account in this order.
    pub fn slots(&mut self, root: &Hash, keys: &[U256]) -> Result<Vec<U256>, TrieError> {
        let mut out = Vec::with_capacity(keys.len());
        for key in keys {
            out.push(read_slot(&mut self.nodes, root, key)?);
        }
        Ok(out)
    }

    /// Some code, if it is on the disk.
    pub fn code(&self, hash: &Hash) -> Option<Arc<Code>> {
        let bytes = read_code(&self.nodes, hash).ok()?;
        Some(Arc::new(Code::new(bytes, *hash)))
    }
}

/// The state after a block, made from its access list.
///
/// This is only right if the list is, so nobody may take it before the block has run.
pub struct Early {
    pub(crate) root: Hash,
    pub(crate) nodes: BTreeMap<Hash, Vec<u8>>,
}

impl Early {
    pub fn root(&self) -> Hash {
        self.root
    }
}

impl Plan {
    /// Starts with what the list says.
    pub fn new(list: &Accesses) -> Plan {
        let mut plan = Plan::default();
        for (address, touched) in &list.accounts {
            let mut planned = Planned {
                changes: touched.clone(),
                ..Planned::default()
            };
            for (part, bytes) in std::mem::take(&mut planned.changes.codes) {
                let hash = keccak256(&bytes);
                let code = Arc::new(Code::new(bytes, hash));
                plan.codes.insert(hash, code);
                planned.codes.push((part, hash));
            }
            plan.accounts.insert(*address, planned);
        }
        plan
    }

    /// Adds an account as it is before the block. Returns whether the block can go by a
    /// plan. An empty account and one with nothing but storage can go away without a word
    /// about it in the list.
    pub fn add_account(&mut self, address: &Address, before: Option<Encoded>) -> bool {
        let is_usual = match &before {
            Some(account) => {
                let has_code = account.code_hash != EMPTY_CODE_HASH;
                let has_slots = account.storage_root != EMPTY_ROOT;
                account.nonce != 0 || has_code || (!account.balance.is_zero() && !has_slots)
            }
            None => true,
        };
        if let Some(planned) = self.accounts.get_mut(address) {
            planned.before = before;
            planned.is_read = true;
        }
        is_usual
    }

    /// Adds slots as they are before the block.
    pub fn add_slots(&mut self, address: &Address, keys: &[U256], values: Vec<U256>) {
        if let Some(planned) = self.accounts.get_mut(address) {
            for (key, value) in keys.iter().zip(values) {
                planned.slots.insert(*key, value);
            }
        }
    }

    /// Takes what the state has of the code that the accounts have now.
    pub fn add_codes(&mut self, state: &State) {
        for planned in self.accounts.values() {
            if let Some(account) = &planned.before {
                if let Some(code) = state.held_code(&account.code_hash) {
                    self.codes.insert(account.code_hash, code);
                }
            }
        }
    }

    /// The account as it was before the block.
    pub(crate) fn first(&self, address: &Address) -> Option<&Encoded> {
        self.accounts.get(address)?.before.as_ref()
    }

    /// The account as it was before the block, or nothing if nobody has read that.
    pub(crate) fn read_account(&self, address: &Address) -> Option<Option<Encoded>> {
        let planned = self.accounts.get(address)?;
        if planned.is_read {
            Some(planned.before.clone())
        } else {
            None
        }
    }

    /// The same for a slot in the storage with this root.
    pub(crate) fn read_slot(&self, address: &Address, root: &Hash, key: &U256) -> Option<U256> {
        let planned = self.accounts.get(address)?;
        match &planned.before {
            Some(before) if before.storage_root == *root => planned.slots.get(key).copied(),
            _ => None,
        }
    }

    /// The account before a part, or nothing if it isn't in the plan. It can also be there
    /// and say that the account doesn't exist.
    pub(crate) fn account(&self, address: &Address, part: u64) -> Option<Option<Encoded>> {
        let planned = self.accounts.get(address)?;
        let mut account = match &planned.before {
            Some(before) => before.clone(),
            None => Encoded::new(),
        };
        account.storage_root = PLANNED_ROOT;
        if let Some(balance) = last_before(&planned.changes.balances, part) {
            account.balance = *balance;
        }
        if let Some(nonce) = last_before(&planned.changes.nonces, part) {
            account.nonce = *nonce;
        }
        if let Some(hash) = last_before(&planned.codes, part) {
            account.code_hash = *hash;
        }
        // An empty account goes away once something touches it, and none was there before.
        let is_empty =
            account.nonce == 0 && account.balance.is_zero() && account.code_hash == EMPTY_CODE_HASH;
        Some(if is_empty { None } else { Some(account) })
    }

    /// The slot before a part, or nothing if it isn't in the plan.
    pub(crate) fn slot(&self, address: &Address, key: &U256, part: u64) -> Option<U256> {
        let planned = self.accounts.get(address)?;
        if let Some(changes) = planned.changes.slots.get(key) {
            if let Some(value) = last_before(changes, part) {
                return Some(*value);
            }
        }
        planned.slots.get(key).copied()
    }
}
