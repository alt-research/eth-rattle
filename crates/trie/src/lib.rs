// Merkle-Patricia tries.
//
// `ordered_root` gives the root of a trie of a block's transactions or the like.
// `Nodes` keeps tries that change, such as the state. `Walk` goes over a range of
// entries, and `check_range` checks one that somebody else has sent.

#[rustfmt::skip]
#[cfg(not(cargo_build))]
mod access;
#[cfg(cargo_build)]
mod access {
    include!(concat!(env!("OUT_DIR"), "/access.rs"));
}
#[rustfmt::skip]
#[cfg(not(cargo_build))]
mod codec;
#[rustfmt::skip]
#[cfg(not(cargo_build))]
mod model;
#[cfg(cargo_build)]
mod codec {
    include!(concat!(env!("OUT_DIR"), "/codec.rs"));
}
#[cfg(test)]
mod consistency;
mod map;
mod nodes;
mod range;
#[rustfmt::skip]
#[cfg(not(cargo_build))]
mod rewrite;
#[cfg(cargo_build)]
mod rewrite {
    include!(concat!(env!("OUT_DIR"), "/rewrite.rs"));
}
#[cfg(test)]
mod whole;
#[rustfmt::skip]
#[cfg(not(cargo_build))]
mod wire;
#[cfg(cargo_build)]
mod wire {
    include!(concat!(env!("OUT_DIR"), "/wire.rs"));
}

use codec::{compact, nibbles};
use hashes::{keccak256, keccak256_many};
use rlp::{put_bytes, put_list};

pub use map::NodeMap;
use nodes::shared;
pub use nodes::{
    Changes, Drafted, Drafter, EMPTY_ROOT, IsOver, Moved, Moving, Nodes, Opened, Part, Reach,
    Reached, Roots, TrieError,
};
pub use nodes::{
    RootOf, StateLinks, is_node, parts_below, state_links, with_known_places, with_places,
    without_places,
};
pub use range::{Below, Checked, Walk, WrongRange, below, check_range, read_path, write_path};

/// One entry: the key's nibbles, and the value.
#[derive(Clone)]
struct Entry {
    path: Vec<u8>,
    value: Vec<u8>,
}

/// The root of the trie that maps the encoding of each index to a value, as
/// for a block's transactions, receipts and withdrawals.
pub fn ordered_root(values: &[Vec<u8>]) -> [u8; 32] {
    let mut some = Vec::with_capacity(values.len());
    for (index, value) in values.iter().enumerate() {
        some.push((index, value.as_slice()));
    }
    root_of_leaves(&ordered_leaves(values.len(), &some))
}

/// A value in the trie of `ordered_root`, as the node above has it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Leaf {
    /// The leaf itself, which is shorter than a hash.
    Short(Vec<u8>),
    Hash([u8; 32]),
}

/// Some of the leaves of `ordered_root` for `count` values, given with their indexes. None
/// depends on the other values, so several threads can share them. Values of about the same
/// length are best together, since four are hashed at a time.
pub fn ordered_leaves(count: usize, values: &[(usize, &[u8])]) -> Vec<Leaf> {
    let mut encoded = Vec::with_capacity(values.len());
    for (index, value) in values {
        let place = place_of(count, *index);
        let path = path_at(count, place);
        // The nodes above have what it shares with its neighbors, and one nibble more.
        let mut depth = 0;
        if place > 0 {
            depth = shared(&path, &path_at(count, place - 1)) + 1;
        }
        if place + 1 < count {
            depth = depth.max(shared(&path, &path_at(count, place + 1)) + 1);
        }
        let way = compact(&path[depth.min(path.len())..], true);
        let mut payload = Vec::with_capacity(value.len() + 16);
        put_bytes(&mut payload, &way);
        put_bytes(&mut payload, value);
        encoded.push(listed(&payload));
    }
    let hashes = hash_long(&encoded);
    let mut out = Vec::with_capacity(values.len());
    for (raw, hash) in encoded.into_iter().zip(hashes) {
        out.push(match hash {
            Some(hash) => Leaf::Hash(hash),
            None => Leaf::Short(raw),
        });
    }
    out
}

/// The root above the leaves of all values, in the order of their indexes.
pub fn root_of_leaves(leaves: &[Leaf]) -> [u8; 32] {
    match leaves {
        [] => return EMPTY_ROOT,
        [Leaf::Hash(hash)] => return *hash,
        [Leaf::Short(raw)] => return keccak256(raw),
        _ => (),
    }
    let mut entries = Vec::with_capacity(leaves.len());
    for place in 0..leaves.len() {
        let path = path_at(leaves.len(), place);
        entries.push((path, &leaves[index_at(leaves.len(), place)]));
    }
    keccak256(&encode_above(&entries, 0))
}

/// The index with the key that comes at some place among those of the first `count`. All up
/// to 127 are encoded as one byte, and that of zero is greater than the others.
fn index_at(count: usize, place: usize) -> usize {
    let single = count.min(128);
    if place + 1 < single {
        place + 1
    } else if place + 1 == single {
        0
    } else {
        place
    }
}

/// The place of an index, which has to be less than `count`.
fn place_of(count: usize, index: usize) -> usize {
    if index == 0 {
        count.clamp(1, 128) - 1
    } else if index < 128 {
        index - 1
    } else {
        index
    }
}

fn path_at(count: usize, place: usize) -> Vec<u8> {
    let mut key = Vec::with_capacity(9);
    rlp::put_u64(&mut key, index_at(count, place) as u64);
    nibbles(&key)
}

/// The encoding of the node above at least two leaves, which are sorted by their paths and
/// agree on the first `depth` nibbles. No path is the start of another.
fn encode_above(entries: &[(Vec<u8>, &Leaf)], depth: usize) -> Vec<u8> {
    let first = &entries[0].0;
    let mut payload = Vec::new();
    // They are sorted, so all of them share what the first and last do.
    let same = shared(first, &entries[entries.len() - 1].0);
    if same > depth {
        put_bytes(&mut payload, &compact(&first[depth..same], false));
        put_child(&mut payload, &encode_above(entries, same));
        return listed(&payload);
    }
    // A branch. First come the nodes below it that aren't leaves, to hash them together.
    let mut groups = Vec::with_capacity(16);
    let mut below = Vec::new();
    let mut at = 0;
    for nibble in 0..16 {
        let start = at;
        while at < entries.len() && entries[at].0.get(depth) == Some(&nibble) {
            at += 1;
        }
        if at - start > 1 {
            below.push(encode_above(&entries[start..at], depth + 1));
        }
        groups.push((start, at));
    }
    let hashes = hash_long(&below);
    let mut nodes = below.iter().zip(&hashes);
    for (start, end) in groups {
        if start == end {
            put_bytes(&mut payload, &[]);
        } else if end - start == 1 {
            match entries[start].1 {
                Leaf::Short(raw) => payload.extend_from_slice(raw),
                Leaf::Hash(hash) => codec::put_hash(&mut payload, hash),
            }
        } else {
            match nodes.next() {
                Some((_, Some(hash))) => codec::put_hash(&mut payload, hash),
                Some((raw, None)) => payload.extend_from_slice(raw),
                None => (),
            }
        }
    }
    put_bytes(&mut payload, &[]);
    listed(&payload)
}

/// The hashes of those nodes that aren't short enough to be in the one above.
fn hash_long(nodes: &[Vec<u8>]) -> Vec<Option<[u8; 32]>> {
    let mut long: Vec<&[u8]> = Vec::with_capacity(nodes.len());
    for node in nodes {
        if !codec::inline(node.len()) {
            long.push(node);
        }
    }
    let mut hashes = keccak256_many(&long).into_iter();
    let mut out = Vec::with_capacity(nodes.len());
    for node in nodes {
        out.push(if !codec::inline(node.len()) {
            hashes.next()
        } else {
            None
        });
    }
    out
}

fn listed(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 4);
    put_list(&mut out, payload);
    out
}

/// A node inside another one: itself if it is short, and else its hash.
fn put_child(out: &mut Vec<u8>, node: &[u8]) {
    if !codec::put_inline(out, node) {
        codec::put_hash(out, &keccak256(node));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::whole::Trie;

    /// The root as the whole trie gives it, for many counts, and with leaves that are short
    /// and long.
    #[test]
    fn makes_the_root_from_its_leaves() {
        for count in (0..300).chain([1000, 65_536 + 3]) {
            for size in [0, 1, 20, 28, 40, 200] {
                if count > 300 && size != 28 {
                    continue;
                }
                let mut values = Vec::new();
                let mut whole = Trie::new();
                for index in 0..count {
                    let value = vec![index as u8; (index * 7) % (size + 1)];
                    let mut key = Vec::new();
                    rlp::put_u64(&mut key, index as u64);
                    whole.insert(&key, value.clone());
                    values.push(value);
                }
                assert_eq!(ordered_root(&values), whole.root(), "{count} up to {size}");
            }
        }
    }

    /// The leaves come out the same in any order, and alone.
    #[test]
    fn makes_leaves_in_any_order() {
        let values: Vec<Vec<u8>> = (0..150).map(|i| vec![i as u8; 1 + i % 60]).collect();
        let mut some = Vec::new();
        for (index, value) in values.iter().enumerate() {
            some.push((index, value.as_slice()));
        }
        let all = ordered_leaves(150, &some);
        some.reverse();
        let mut backwards = ordered_leaves(150, &some);
        backwards.reverse();
        assert_eq!(all, backwards);
        for (index, leaf) in all.iter().enumerate() {
            let alone = ordered_leaves(150, &[(index, values[index].as_slice())]);
            assert_eq!(alone, std::slice::from_ref(leaf));
        }
        assert_eq!(root_of_leaves(&all), ordered_root(&values));
    }
}
