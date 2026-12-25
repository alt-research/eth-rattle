// Merkle-Patricia tries.
//
// `Trie` gives the root of a trie that is built from all of its entries at
// once. `Nodes` keeps tries that change, such as the state. `Walk` goes over a
// range of entries, and `check_range` checks one that somebody else has sent.

mod nodes;
mod range;

use hashes::{keccak256, keccak256_many};
use rlp::{put_bytes, put_list};

pub use nodes::{Changes, EMPTY_ROOT, NodeMap, Nodes, Reach, TrieError, is_node, parts_below};
pub use range::{Below, Checked, Walk, WrongRange, below, check_range, read_path, write_path};

/// One entry: the key's nibbles, and the value.
#[derive(Clone)]
struct Entry {
    path: Vec<u8>,
    value: Vec<u8>,
}

/// The entries of a trie, in any order.
pub struct Trie {
    entries: Vec<Entry>,
}

impl Default for Trie {
    fn default() -> Trie {
        Trie::new()
    }
}

impl Trie {
    pub fn new() -> Trie {
        Trie {
            entries: Vec::new(),
        }
    }

    /// Adds an entry. Each key may be added only once, and its value can't be
    /// empty.
    pub fn insert(&mut self, key: &[u8], value: Vec<u8>) {
        self.entries.push(Entry {
            path: nibbles(key),
            value,
        });
    }

    pub fn root(mut self) -> [u8; 32] {
        if self.entries.is_empty() {
            return EMPTY_ROOT;
        }
        self.entries.sort_by(|a, b| a.path.cmp(&b.path));
        keccak256(&encode_node(&self.entries, 0))
    }
}

/// The root of the trie that maps the encoding of each index to a value, as
/// for a block's transactions, receipts and withdrawals.
pub fn ordered_root(values: Vec<Vec<u8>>) -> [u8; 32] {
    let mut trie = Trie::new();
    for (index, value) in values.into_iter().enumerate() {
        let mut key = Vec::new();
        rlp::put_u64(&mut key, index as u64);
        trie.insert(&key, value);
    }
    trie.root()
}

fn nibbles(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 * bytes.len());
    for &byte in bytes {
        out.push(byte >> 4);
        out.push(byte & 15);
    }
    out
}

/// Packs nibbles two to a byte, after a flag for an odd count and for a leaf.
fn compact(path: &[u8], is_leaf: bool) -> Vec<u8> {
    let flag = if is_leaf { 0x20 } else { 0 };
    let mut out = Vec::with_capacity(path.len() / 2 + 1);
    let mut i = 0;
    if path.len() % 2 == 1 {
        out.push(flag | 0x10 | path[0]);
        i = 1;
    } else {
        out.push(flag);
    }
    while i < path.len() {
        out.push(path[i] << 4 | path[i + 1]);
        i += 2;
    }
    out
}

/// The encoding of the node that holds `entries`, which are sorted, differ,
/// and agree on their first `depth` nibbles. There is at least one.
fn encode_node(entries: &[Entry], depth: usize) -> Vec<u8> {
    let first = &entries[0].path;
    let mut payload = Vec::new();
    if entries.len() == 1 {
        put_bytes(&mut payload, &compact(&first[depth..], true));
        put_bytes(&mut payload, &entries[0].value);
        return listed(&payload);
    }
    // They are sorted, so all of them share what the first and last do.
    let last = &entries[entries.len() - 1].path;
    let mut shared = depth;
    while shared < first.len() && shared < last.len() && first[shared] == last[shared] {
        shared += 1;
    }
    if shared > depth {
        put_bytes(&mut payload, &compact(&first[depth..shared], false));
        put_child(&mut payload, &encode_node(entries, shared));
        return listed(&payload);
    }
    // A branch. Only the first entry can end here.
    let mut at = if first.len() == depth { 1 } else { 0 };
    let mut children = Vec::with_capacity(16);
    let mut nibble = 0;
    while nibble < 16 {
        let start = at;
        while at < entries.len() && entries[at].path[depth] == nibble {
            at += 1;
        }
        if start == at {
            children.push(Vec::new());
        } else {
            children.push(encode_node(&entries[start..at], depth + 1));
        }
        nibble += 1;
    }
    // The children that are hashed are hashed four at a time.
    let mut long: Vec<&[u8]> = Vec::new();
    for child in &children {
        if child.len() >= 32 {
            long.push(child);
        }
    }
    let hashes = keccak256_many(&long);
    let mut next = 0;
    for child in &children {
        if child.is_empty() {
            put_bytes(&mut payload, &[]);
        } else if child.len() < 32 {
            payload.extend_from_slice(child);
        } else {
            put_bytes(&mut payload, &hashes[next]);
            next += 1;
        }
    }
    if first.len() == depth {
        put_bytes(&mut payload, &entries[0].value);
    } else {
        put_bytes(&mut payload, &[]);
    }
    listed(&payload)
}

fn listed(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 4);
    put_list(&mut out, payload);
    out
}

/// A node inside another one: itself if it is short, and else its hash.
fn put_child(out: &mut Vec<u8>, node: &[u8]) {
    if node.len() < 32 {
        out.extend_from_slice(node);
    } else {
        put_bytes(out, &keccak256(node));
    }
}
