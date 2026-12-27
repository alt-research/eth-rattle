// Tries that are built from all of their entries at once, for tests of the others.

use hashes::{keccak256, keccak256_many};
use rlp::put_bytes;

use crate::{EMPTY_ROOT, Entry, compact, listed, nibbles, put_child};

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
