// What a block has changed, as the tries take it.
//
// For each account that may be different, this hashes its address and the numbers of the slots that
// were written, and finds what is still to do in the trie of its storage after a draft. A block of
// mainnet has hundreds of such accounts, so several threads take them in pieces.

use std::collections::BTreeMap;
use std::sync::Arc;

use flat::{Change as FlatChange, Flat};
use hashes::keccak256_many;
use threads::{Crew, Work};
use trie::{Changes, Nodes, TrieError};

use crate::draft::Ahead;
use crate::flats::encode_slot;
use crate::state::{Account, encode_slot_for_tries, has_changed};
use crate::{Address, Hash};

/// How many accounts a thread takes at once, and how many threads there are at most. More of them
/// would take longer to wake than they save.
const ACCOUNTS_AT_ONCE: usize = 24;
const THREADS: usize = 8;

pub(crate) type Accounts = BTreeMap<Address, Option<Account>>;
pub(crate) type Storages = BTreeMap<Address, Arc<Ahead>>;

/// An account that may be different.
#[derive(Debug)]
pub(crate) struct Listed {
    /// The hash of its address.
    pub name: Hash,
    /// The root of its storage to begin with, and what to change there, if there is anything.
    pub storage: Option<(Hash, Changes)>,
}

/// The accounts of a block, for several threads.
struct Listing {
    accounts: Arc<Accounts>,
    /// The first account of each piece.
    starts: Vec<Address>,
    storages: Arc<Storages>,
    flat: Option<Arc<Flat>>,
    /// Those of the draft too, if there is one.
    nodes: Option<Nodes>,
}

type Part = Result<(Vec<Listed>, Vec<FlatChange>), TrieError>;

impl Work for Listing {
    type Own = Option<Nodes>;
    type Done = Part;

    fn start(&self) -> Option<Nodes> {
        self.nodes.as_ref().map(Nodes::share_on)
    }

    fn piece(&self, nodes: &mut Option<Nodes>, index: usize) -> Part {
        let piece = self.accounts.range(self.starts[index]..);
        let mut addresses = Vec::with_capacity(ACCOUNTS_AT_ONCE);
        let mut keys = Vec::new();
        let mut slots = Vec::with_capacity(ACCOUNTS_AT_ONCE);
        for (address, account) in piece.take(ACCOUNTS_AT_ONCE) {
            if !has_changed(account) {
                continue;
            }
            addresses.push(address);
            let mut values = Vec::new();
            if let Some(account) = account {
                for key in &account.written {
                    // Those from before its storage was cleared aren't there any more.
                    if let Some(value) = account.storage.get(key) {
                        keys.push(key.to_be_bytes());
                        values.push(value);
                    }
                }
                slots.push((account.storage_root, values));
            } else {
                slots.push((trie::EMPTY_ROOT, values));
            }
        }
        let names: Vec<&[u8]> = addresses.iter().map(|address| &address[..]).collect();
        let names = keccak256_many(&names);
        let keys: Vec<&[u8]> = keys.iter().map(|key| &key[..]).collect();
        let mut keys = keccak256_many(&keys).into_iter();

        let mut listed = Vec::with_capacity(names.len());
        let mut flat_changes = Vec::new();
        for ((address, name), (root, values)) in addresses.iter().zip(names).zip(slots) {
            let mut changes = Vec::with_capacity(values.len());
            for (value, key) in values.into_iter().zip(&mut keys) {
                if let Some(flat) = &self.flat {
                    flat_changes.push(FlatChange {
                        key: flat.slot(&name, &key),
                        value: encode_slot(value),
                    });
                }
                changes.push((key.to_vec(), encode_slot_for_tries(value)));
            }
            let mut storage = None;
            if !changes.is_empty() {
                storage = Some(match (self.storages.get(*address), &mut *nodes) {
                    (Some(ahead), Some(nodes)) => ahead.begin(root, changes, nodes)?,
                    _ => (root, changes),
                });
            }
            listed.push(Listed { name, storage });
        }
        Ok((listed, flat_changes))
    }
}

/// Lists all accounts that may be different, in order, and what a flat state has to know of
/// their slots.
pub(crate) fn list(
    accounts: &Arc<Accounts>,
    storages: &Arc<Storages>,
    flat: &Option<Arc<Flat>>,
    nodes: &Nodes,
    crew: Option<&Arc<Crew>>,
) -> Part {
    let starts = accounts.keys().step_by(ACCOUNTS_AT_ONCE).copied();
    let listing = Arc::new(Listing {
        accounts: Arc::clone(accounts),
        starts: starts.collect(),
        storages: Arc::clone(storages),
        flat: flat.clone(),
        nodes: match storages.is_empty() {
            true => None,
            false => Some(nodes.share().map_err(|_| TrieError::Disk)?),
        },
    });
    let pieces = listing.starts.len();
    let parts = match crew {
        Some(crew) => crew.share_out(listing, pieces, THREADS),
        None => {
            let mut own = listing.start();
            let parts = (0..pieces).map(|index| listing.piece(&mut own, index));
            parts.collect()
        }
    };
    let mut listed = Vec::with_capacity(accounts.len());
    let mut flat_changes = Vec::new();
    for part in parts {
        let (accounts, changes) = part?;
        listed.extend(accounts);
        flat_changes.extend(changes);
    }
    Ok((listed, flat_changes))
}
