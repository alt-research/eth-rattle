// The state after a block, made from its access list (EIP-7928) while the block runs.
//
// This is only right if the list is, so nobody may take it before the block has run.
//
// Several threads share the work. The storage of each account comes first, in several pieces if
// much of it changes. Then come the accounts, whose trie has a piece for each first nibble of a
// key. Those need the new roots of the storage, so they wait until all of these are there. That
// can't hold up everybody: threads take the pieces in order, so whatever a piece waits for has a
// thread already.

use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};

use flat::{Change, Flat};
use hashes::keccak256;
use rlp::{put_bytes, put_list, put_u64, put_u256};
use threads::Work;
use trie::{Changes, NodeMap, Nodes, Opened, Part, TrieError};

use crate::accesses::{Accesses, Touched};
use crate::flats::{encode_account, encode_slot};
use crate::plan::{Plan, storage_root};
use crate::state::Lead;
use crate::{Address, Hash};

/// How many changes to accounts and slots are worth a piece of their own.
const CHANGES_PER_PIECE: usize = 12;
/// How many parts a trie has.
const PARTS: usize = 16;

/// An account that the block changes.
struct Changed {
    address: Address,
    /// The hash of its address.
    key: OnceLock<Hash>,
    /// How many of its slots change.
    slots: usize,
    /// The root of its new storage, if that changes.
    root: OnceLock<Hash>,
    /// The rest is for storage that has more than one piece.
    opened: OnceLock<Opened>,
    changes: OnceLock<Changes>,
    parts: Mutex<Vec<Part>>,
    /// How many of the pieces aren't done.
    left: AtomicUsize,
}

enum Piece {
    /// The storage of some accounts.
    Accounts(Range<usize>),
    /// Some parts of the storage of an account.
    Storage(usize, Range<usize>),
    /// One part of the trie of all accounts.
    Top(usize),
}

/// What there is to do for the state after a block.
pub struct Making {
    list: Arc<Accesses>,
    plan: Arc<Plan>,
    /// What each thread makes its nodes from, until all are done.
    lead: Mutex<Option<Arc<Lead>>>,
    accounts: Vec<Changed>,
    pieces: Vec<Piece>,
    /// How many pieces with storage aren't done.
    left: Mutex<usize>,
    has_changed: Condvar,
    /// Whether nobody needs the rest, because something is wrong or the block isn't valid.
    is_over: AtomicBool,
    top: OnceLock<Opened>,
}

/// What a piece has made.
pub struct Made {
    nodes: NodeMap,
    top: Option<Part>,
    /// The root of all accounts, if their trie has no parts.
    root: Option<Hash>,
}

fn is_changed(touched: &Touched) -> bool {
    !touched.balances.is_empty()
        || !touched.nonces.is_empty()
        || !touched.codes.is_empty()
        || touched.slots.values().any(|changes| !changes.is_empty())
}

impl Making {
    /// Shares out the changes of a list. `lead` is for the state before the block, and `plan`
    /// is from the same list.
    pub fn new(list: &Arc<Accesses>, plan: &Arc<Plan>, lead: &Arc<Lead>) -> Making {
        let mut accounts = Vec::new();
        let mut pieces = Vec::new();
        let mut large = Vec::new();
        let (mut start, mut count) = (0, 0);
        for (address, touched) in &list.accounts {
            if !is_changed(touched) {
                continue;
            }
            let changed = touched.slots.values().filter(|slot| !slot.is_empty());
            let slots = changed.count();
            let index = accounts.len();
            let mut left = 1;
            // The most that divides the parts evenly.
            while left < PARTS && slots >= 2 * left * CHANGES_PER_PIECE {
                left *= 2;
            }
            if left > 1 {
                for part in 0..left {
                    let size = PARTS / left;
                    large.push(Piece::Storage(index, part * size..(part + 1) * size));
                }
            }
            accounts.push(Changed {
                address: *address,
                key: OnceLock::new(),
                slots,
                root: OnceLock::new(),
                opened: OnceLock::new(),
                changes: OnceLock::new(),
                parts: Mutex::new(Vec::new()),
                left: AtomicUsize::new(left),
            });
            count += 1;
            if left == 1 {
                count += slots;
            }
            if count >= CHANGES_PER_PIECE {
                pieces.push(Piece::Accounts(start..accounts.len()));
                (start, count) = (accounts.len(), 0);
            }
        }
        if start < accounts.len() {
            pieces.push(Piece::Accounts(start..accounts.len()));
        }
        // What takes longest begins first.
        large.append(&mut pieces);
        let left = large.len();
        for part in 0..PARTS {
            large.push(Piece::Top(part));
        }
        Making {
            list: Arc::clone(list),
            plan: Arc::clone(plan),
            lead: Mutex::new(Some(Arc::clone(lead))),
            accounts,
            pieces: large,
            left: Mutex::new(left),
            has_changed: Condvar::new(),
            is_over: AtomicBool::new(false),
            top: OnceLock::new(),
        }
    }

    pub fn pieces(&self) -> usize {
        self.pieces.len()
    }

    /// Says that nobody needs the rest.
    pub fn stop(&self) {
        // With the lock, no thread is between looking at this and waiting.
        let left = self.left.lock();
        self.is_over.store(true, Ordering::Relaxed);
        drop(left);
        self.has_changed.notify_all();
    }

    /// Lets go of the state before the block. No thread may be at work.
    pub fn end(&self) {
        if let Ok(mut lead) = self.lead.lock() {
            *lead = None;
        }
    }

    /// Puts together what the pieces have made, in the nodes of the state before the block, and
    /// returns the root of the new one. Returns nothing if something was wrong.
    pub(crate) fn join(&self, nodes: &mut Nodes, made: Vec<Option<Made>>) -> Option<Hash> {
        let mut root = None;
        let mut parts = Vec::with_capacity(PARTS);
        for one in made {
            let one = one?;
            nodes.add_own(one.nodes);
            parts.extend(one.top);
            root = root.or(one.root);
        }
        match root {
            Some(root) => Some(root),
            None => nodes.close(self.top.get()?, parts).ok(),
        }
    }

    /// What is different in a flat state after the block. All pieces have to be done.
    pub(crate) fn flat_changes(
        &self,
        flat: &Flat,
        nodes: &mut Nodes,
        root: &Hash,
    ) -> Option<Vec<Change>> {
        let mut out = Vec::new();
        for changed in &self.accounts {
            let hash = changed.key.get()?;
            let touched = self.list.accounts.get(&changed.address)?;
            for (key, changes) in &touched.slots {
                if let Some((_, value)) = changes.last() {
                    out.push(Change {
                        key: flat.slot(hash, &keccak256(&key.to_be_bytes())),
                        value: encode_slot(value),
                    });
                }
            }
            let after = self.plan.account(&changed.address, u64::MAX, nodes, root);
            let value = match after.ok()?? {
                Some(mut account) => {
                    account.storage_root = match changed.slots {
                        0 => self.old_root(&changed.address, nodes, root).ok()?,
                        _ => *changed.root.get()?,
                    };
                    Some(encode_account(&account))
                }
                None => None,
            };
            out.push(Change {
                key: flat.account(hash),
                value,
            });
        }
        Some(out)
    }

    /// The changed slots of an account, for its trie.
    fn slots(&self, changed: &Changed) -> Changes {
        let mut out = Vec::with_capacity(changed.slots);
        if let Some(touched) = self.list.accounts.get(&changed.address) {
            for (key, changes) in &touched.slots {
                if let Some((_, value)) = changes.last() {
                    let mut encoded = Vec::new();
                    if !value.is_zero() {
                        put_u256(&mut encoded, value);
                    }
                    out.push((keccak256(&key.to_be_bytes()).to_vec(), encoded));
                }
            }
        }
        out
    }

    /// The root of an account's storage before the block.
    fn old_root(
        &self,
        address: &Address,
        nodes: &mut Nodes,
        root: &Hash,
    ) -> Result<Hash, TrieError> {
        match self.plan.first(address, nodes, root)? {
            Some(before) => Ok(storage_root(before)),
            None => Err(TrieError::Node),
        }
    }

    fn accounts(
        &self,
        range: Range<usize>,
        nodes: &mut Nodes,
        root: &Hash,
    ) -> Result<(), TrieError> {
        for changed in &self.accounts[range] {
            changed.key.get_or_init(|| keccak256(&changed.address));
            if changed.slots > 0 && changed.left.load(Ordering::Relaxed) == 1 {
                let old = self.old_root(&changed.address, nodes, root)?;
                let new = nodes.update(&old, self.slots(changed))?;
                changed.root.get_or_init(|| new);
            }
        }
        Ok(())
    }

    fn storage(
        &self,
        changed: &Changed,
        range: Range<usize>,
        nodes: &mut Nodes,
        root: &Hash,
    ) -> Result<(), TrieError> {
        let old = self.old_root(&changed.address, nodes, root)?;
        let opened = match changed.opened.get() {
            Some(opened) => opened,
            None => {
                let opened = nodes.open(&old, 32)?;
                changed.opened.get_or_init(|| opened)
            }
        };
        let changes = changed.changes.get_or_init(|| self.slots(changed));
        if !opened.has_parts() {
            // One thread has to do it all.
            if range.start == 0 {
                let new = nodes.update(&old, changes.clone())?;
                changed.root.get_or_init(|| new);
            }
            return Ok(());
        }
        let mut made = Vec::with_capacity(range.len());
        for nibble in range {
            let some = with_nibble(changes, nibble);
            if !some.is_empty() {
                made.push(nodes.change_part(opened, nibble, some)?);
            }
        }
        let mut parts = changed.parts.lock().map_err(|_| TrieError::Node)?;
        parts.append(&mut made);
        // Whoever is last puts them together.
        if changed.left.fetch_sub(1, Ordering::Relaxed) == 1 {
            let new = nodes.close(opened, std::mem::take(&mut *parts))?;
            changed.root.get_or_init(|| new);
        }
        Ok(())
    }

    /// Waits until all storage is done. Says whether the rest is still needed.
    fn wait(&self) -> bool {
        let Ok(mut left) = self.left.lock() else {
            return false;
        };
        while *left > 0 && !self.is_over.load(Ordering::Relaxed) {
            left = match self.has_changed.wait(left) {
                Ok(left) => left,
                Err(_) => return false,
            };
        }
        !self.is_over.load(Ordering::Relaxed)
    }

    /// The accounts whose keys begin with a nibble, or all of them.
    fn encoded(
        &self,
        nibble: Option<usize>,
        nodes: &mut Nodes,
        root: &Hash,
    ) -> Result<Changes, TrieError> {
        let mut out = Vec::new();
        for changed in &self.accounts {
            let key = changed.key.get().ok_or(TrieError::Node)?;
            if nibble.is_some_and(|nibble| (key[0] >> 4) as usize != nibble) {
                continue;
            }
            let after = self.plan.account(&changed.address, u64::MAX, nodes, root)?;
            let mut encoded = Vec::new();
            if let Some(account) = after.ok_or(TrieError::Node)? {
                let storage = match changed.slots {
                    0 => self.old_root(&changed.address, nodes, root)?,
                    _ => *changed.root.get().ok_or(TrieError::Node)?,
                };
                let mut fields = Vec::new();
                put_u64(&mut fields, account.nonce);
                put_u256(&mut fields, &account.balance);
                put_bytes(&mut fields, &storage);
                put_bytes(&mut fields, &account.code_hash);
                put_list(&mut encoded, &fields);
            }
            out.push((key.to_vec(), encoded));
        }
        Ok(out)
    }

    fn top(&self, nibble: usize, nodes: &mut Nodes, root: &Hash) -> Result<Made, TrieError> {
        let opened = match self.top.get() {
            Some(opened) => opened,
            None => {
                let opened = nodes.open(root, 32)?;
                self.top.get_or_init(|| opened)
            }
        };
        let mut made = Made {
            nodes: NodeMap::default(),
            top: None,
            root: None,
        };
        if opened.has_parts() {
            let changes = self.encoded(Some(nibble), nodes, root)?;
            if !changes.is_empty() {
                made.top = Some(nodes.change_part(opened, nibble, changes)?);
            }
        } else if nibble == 0 {
            let changes = self.encoded(None, nodes, root)?;
            made.root = Some(nodes.update(root, changes)?);
        }
        Ok(made)
    }
}

fn with_nibble(changes: &Changes, nibble: usize) -> Changes {
    let mut out = Vec::new();
    for (key, value) in changes {
        if (key[0] >> 4) as usize == nibble {
            out.push((key.clone(), value.clone()));
        }
    }
    out
}

/// Says that a piece with storage is done, also if its thread dies.
struct Storing<'a> {
    making: &'a Making,
    has_worked: bool,
}

impl Drop for Storing<'_> {
    fn drop(&mut self) {
        if !self.has_worked {
            self.making.stop();
        } else if let Ok(mut left) = self.making.left.lock() {
            *left -= 1;
            if *left == 0 {
                self.making.has_changed.notify_all();
            }
        }
    }
}

impl Work for Making {
    type Own = Option<(Nodes, Hash)>;
    /// Nothing if something is wrong.
    type Done = Option<Made>;

    fn start(&self) -> Option<(Nodes, Hash)> {
        let lead = self.lead.lock().ok()?.clone()?;
        Some(lead.nodes())
    }

    fn piece(&self, own: &mut Option<(Nodes, Hash)>, index: usize) -> Option<Made> {
        let result = match &self.pieces[index] {
            Piece::Top(nibble) => {
                if !self.wait() {
                    return None;
                }
                let (nodes, root) = own.as_mut()?;
                self.top(*nibble, nodes, root)
            }
            piece => {
                let mut storing = Storing {
                    making: self,
                    has_worked: false,
                };
                if self.is_over.load(Ordering::Relaxed) {
                    return None;
                }
                let (nodes, root) = own.as_mut()?;
                let result = match piece {
                    Piece::Accounts(range) => self.accounts(range.clone(), nodes, root),
                    Piece::Storage(at, range) => {
                        self.storage(&self.accounts[*at], range.clone(), nodes, root)
                    }
                    Piece::Top(_) => Ok(()),
                };
                storing.has_worked = result.is_ok();
                result.map(|()| Made {
                    nodes: NodeMap::default(),
                    top: None,
                    root: None,
                })
            }
        };
        let mut made = match result {
            Ok(made) => made,
            Err(_) => {
                self.stop();
                return None;
            }
        };
        if let Some((nodes, _)) = own {
            made.nodes = nodes.take_own();
        }
        Some(made)
    }
}
