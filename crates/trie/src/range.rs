// Parts of tries, as nodes send them to each other: the entries between two keys with
// the nodes that prove them, and single nodes by the way to them.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use hashes::keccak256;

use crate::nodes::plain;
use crate::nodes::{Link, Near, Node, Nodes, TrieError, decode_held, decode_node, joined, link_to};
use crate::{Entry, compact, nibbles};

type Hash = [u8; 32];

/// More nodes than this never prove a range: there are two ways down, each of which has
/// at most one node for each nibble of a key.
const MOST_PROOF: usize = 256;

/// Packs nibbles, of which there is an even number.
fn packed(path: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(path.len() / 2);
    for pair in path.chunks(2) {
        out.push(pair[0] << 4 | pair[1]);
    }
    out
}

/// The nibbles of a way to a node, as another one has packed them.
pub fn read_path(packed: &[u8]) -> Option<Vec<u8>> {
    if packed.is_empty() || packed[0] >= 0x40 {
        return None;
    }
    let path = nibbles(packed);
    let skipped = if path[0] % 2 == 1 { 1 } else { 2 };
    Some(path[skipped..].to_vec())
}

/// Packs the way to a node.
pub fn write_path(path: &[u8]) -> Vec<u8> {
    compact(path, false)
}

// Reading.

/// A key and its value.
type Pair = (Vec<u8>, Vec<u8>);
/// The same with a place.
type Placed = (Vec<u8>, Vec<u8>, u64);

/// Goes over the entries of a trie in the order of their keys.
pub struct Walk {
    /// What is still to come, with the next one last, and the way to each.
    left: Vec<(Vec<u8>, Link)>,
    /// The first key that counts, as nibbles.
    start: Vec<u8>,
}

impl Walk {
    /// Starts at a key, which doesn't have to be there.
    pub fn new(root: &Hash, start: &[u8]) -> Walk {
        Walk {
            left: vec![(Vec::new(), link_to(root))],
            start: nibbles(start),
        }
    }

    /// All entries of a trie whose root was once at this place, or zero.
    pub fn below(root: &Hash, near: u64) -> Walk {
        let mut walk = Walk::new(root, &[0; 32]);
        if let Some((_, Link::Hash(_, place))) = walk.left.last_mut() {
            *place = Near(near);
        }
        walk
    }

    /// Takes away about half of what is still to come, for somebody else.
    pub fn split(&mut self) -> Option<Walk> {
        if self.left.len() < 2 {
            return None;
        }
        // The first ones are nearest to the root, and so have the most below them.
        let rest = self.left.split_off(self.left.len() / 2);
        Some(Walk {
            left: std::mem::replace(&mut self.left, rest),
            start: self.start.clone(),
        })
    }

    /// The next entry: its key and its value.
    pub fn next(&mut self, nodes: &Nodes) -> Result<Option<Pair>, TrieError> {
        let found = self.next_near(nodes)?;
        Ok(found.map(|(key, value, _)| (key, value)))
    }

    /// The same, and where the trie is whose root the value has, or zero.
    pub fn next_near(&mut self, nodes: &Nodes) -> Result<Option<Placed>, TrieError> {
        self.next_with(|hash, near| nodes.raw_once(hash, Near(near)))
    }

    /// Reuse the normal key walk without opening the files for recovery.
    pub fn next_inspected(&mut self, index: &disk::ReadIndex) -> Result<Option<Placed>, TrieError> {
        self.next_with(|hash, near| {
            let at = index
                .locate(hash, near)
                .map_err(|_| TrieError::Disk)?
                .ok_or(TrieError::Missing(*hash))?;
            Ok(index.piece(at).map_err(|_| TrieError::Disk)?.bytes)
        })
    }

    fn next_with(
        &mut self,
        load: impl Fn(&Hash, u64) -> Result<Vec<u8>, TrieError>,
    ) -> Result<Option<Placed>, TrieError> {
        while let Some((path, link)) = self.left.pop() {
            let node = match &link {
                Link::Empty => continue,
                Link::Inline(raw) => decode_node(raw)?,
                Link::Hash(hash, near) => decode_held(&load(hash, near.0)?)?,
            };
            match node {
                Node::Leaf(rest, value, near) => {
                    let path = joined(&path, &rest);
                    if path.len() != self.start.len() {
                        return Err(TrieError::Node);
                    }
                    if path >= self.start {
                        return Ok(Some((packed(&path), value, near.0)));
                    }
                }
                Node::Extension(part, next) => self.push(joined(&path, &part), next)?,
                Node::Branch(links) => {
                    for (nibble, next) in links.into_iter().enumerate().rev() {
                        self.push(joined(&path, &[nibble as u8]), next)?;
                    }
                }
            }
        }
        Ok(None)
    }

    fn push(&mut self, path: Vec<u8>, link: Link) -> Result<(), TrieError> {
        if link == Link::Empty {
            return Ok(());
        }
        if path.len() > self.start.len() {
            return Err(TrieError::Node);
        }
        // All of it comes before the start.
        if path[..] < self.start[..path.len()] {
            return Ok(());
        }
        self.left.push((path, link));
        Ok(())
    }
}

impl Nodes {
    /// The encoded node that is exactly at this way from the root, if there is one that
    /// isn't inside another node. Counts how many nodes it has read.
    pub fn node_at(
        &mut self,
        root: &Hash,
        path: &[u8],
        reads: &mut usize,
    ) -> Result<Option<Vec<u8>>, TrieError> {
        let mut at = 0;
        let mut link = link_to(root);
        loop {
            let raw = match &link {
                Link::Empty => return Ok(None),
                Link::Inline(_) if at == path.len() => return Ok(None),
                Link::Inline(raw) => raw.clone(),
                Link::Hash(hash, near) => {
                    *reads += 1;
                    self.raw(hash, *near)?.clone()
                }
            };
            if at == path.len() {
                return Ok(Some(plain(&raw).to_vec()));
            }
            match decode_held(&raw)? {
                Node::Leaf(_, _, _) => return Ok(None),
                Node::Extension(part, next) => {
                    if path[at..].len() < part.len() || path[at..at + part.len()] != part[..] {
                        return Ok(None);
                    }
                    at += part.len();
                    link = next;
                }
                Node::Branch(links) => {
                    link = links[path[at] as usize].clone();
                    at += 1;
                }
            }
        }
    }
}

/// What is right below a node, with the way there from the root.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Below {
    Node(Vec<u8>, Hash),
    /// An entry, with its key.
    Value(Vec<u8>, Vec<u8>),
}

/// What is right below an encoded node at this way from the root, in a trie whose keys
/// have so many bytes.
pub fn below(raw: &[u8], path: &[u8], key_size: usize) -> Result<Vec<Below>, TrieError> {
    let mut out = Vec::new();
    // Short nodes are inside others.
    let mut inside = vec![(path.to_vec(), raw.to_vec())];
    while let Some((path, raw)) = inside.pop() {
        let links = match decode_node(&raw)? {
            Node::Leaf(rest, value, _) => {
                let path = joined(&path, &rest);
                if path.len() != 2 * key_size {
                    return Err(TrieError::Node);
                }
                out.push(Below::Value(packed(&path), value));
                continue;
            }
            Node::Extension(part, next) => vec![(joined(&path, &part), next)],
            Node::Branch(all) => {
                let mut links = Vec::with_capacity(16);
                for (nibble, next) in all.into_iter().enumerate() {
                    links.push((joined(&path, &[nibble as u8]), next));
                }
                links
            }
        };
        for (path, link) in links {
            match link {
                Link::Empty => (),
                _ if path.len() > 2 * key_size => return Err(TrieError::Node),
                Link::Hash(hash, _) => out.push(Below::Node(path, hash)),
                Link::Inline(raw) => inside.push((path, raw)),
            }
        }
    }
    Ok(out)
}

// Checking.

/// What somebody says is in a trie isn't what is there.
#[derive(PartialEq, Eq, Debug)]
pub struct WrongRange;

impl From<TrieError> for WrongRange {
    fn from(_: TrieError) -> WrongRange {
        WrongRange
    }
}

/// A range that is right.
#[derive(Debug)]
pub struct Checked {
    /// Whether the trie has entries after the last one.
    pub has_more: bool,
    /// All nodes that have only entries from the range below them. Each comes after those, and so
    /// does each of the others, so that whoever writes them knows where the ones below are.
    pub whole: Vec<(Hash, Vec<u8>)>,
    /// Those that also have others below them.
    pub partial: Vec<(Hash, Vec<u8>)>,
}

/// Checks that a trie has exactly these entries from the key `start` up to the last one
/// of them, or if there are none, that nothing comes from `start` on. `proof` has the
/// nodes on the ways to both ends. If it is empty, the entries have to be the whole trie.
///
/// This goes down from the root over the nodes of the proof, each of which has the hash
/// that the one above it names. Whatever lies fully between the two ends has to be what
/// the entries make, so none of them can be missing, changed or added.
pub fn check_range(
    root: &Hash,
    start: &[u8],
    entries: &[Pair],
    proof: &[Vec<u8>],
) -> Result<Checked, WrongRange> {
    if proof.len() > MOST_PROOF {
        return Err(WrongRange);
    }
    let mut sorted: Vec<Entry> = Vec::with_capacity(entries.len());
    for (key, value) in entries {
        let is_next = match sorted.last() {
            Some(last) => nibbles(key) > last.path,
            None => key[..] >= *start,
        };
        if !is_next || key.len() != start.len() || value.is_empty() {
            return Err(WrongRange);
        }
        sorted.push(Entry {
            path: nibbles(key),
            value: value.clone(),
        });
    }
    let mut check = Check {
        proof: BTreeMap::new(),
        start: nibbles(start),
        end: None,
        built: Nodes::new(),
        has_more: false,
        whole: Vec::new(),
        partial: Vec::new(),
    };
    check.built.start_trial();
    let top = link_to(root);
    if proof.is_empty() {
        let built = match check.built.build(&sorted, 0) {
            Link::Inline(raw) => link_to(&check.built.add(raw)),
            built => built,
        };
        if built != top {
            return Err(WrongRange);
        }
    } else {
        for raw in proof {
            check.proof.insert(keccak256(raw), raw);
        }
        check.end = sorted.last().map(|last| last.path.clone());
        check.go(&top, &[], &sorted)?;
    }
    let mut whole = check.built.into_added();
    whole.extend(check.whole);
    Ok(Checked {
        has_more: check.has_more,
        whole,
        partial: check.partial,
    })
}

struct Check<'a> {
    proof: BTreeMap<Hash, &'a Vec<u8>>,
    /// The first key that counts and the last one, as nibbles. Without a last one, all
    /// from the first on do.
    start: Vec<u8>,
    end: Option<Vec<u8>>,
    /// The nodes that the entries make.
    built: Nodes,
    has_more: bool,
    whole: Vec<(Hash, Vec<u8>)>,
    partial: Vec<(Hash, Vec<u8>)>,
}

impl<'a> Check<'a> {
    /// Checks what is below a link. `entries` are those whose keys start with the way to
    /// it. Returns whether nothing is there but them.
    fn go(&mut self, link: &Link, path: &[u8], entries: &[Entry]) -> Result<bool, WrongRange> {
        let depth = path.len();
        if depth > self.start.len() {
            return Err(WrongRange);
        }
        let from_start = path.cmp(&self.start[..depth]);
        let to_end = match &self.end {
            Some(end) => path.cmp(&end[..depth]),
            None => Ordering::Less,
        };
        if from_start == Ordering::Less || to_end == Ordering::Greater {
            // All of it is outside.
            if !entries.is_empty() {
                return Err(WrongRange);
            }
            if *link == Link::Empty {
                return Ok(true);
            }
            if to_end == Ordering::Greater {
                self.has_more = true;
            }
            return Ok(false);
        }
        let is_after_start =
            from_start == Ordering::Greater || !self.start[depth..].iter().any(|n| *n != 0);
        let is_before_end = match &self.end {
            Some(end) => to_end == Ordering::Less || !end[depth..].iter().any(|n| *n != 15),
            None => true,
        };
        // The top one always has a hash, also if it is short.
        if is_after_start && is_before_end && depth > 0 {
            if self.built.build(entries, depth) != *link {
                return Err(WrongRange);
            }
            return Ok(true);
        }

        let raw = match link {
            Link::Empty if entries.is_empty() => return Ok(true),
            Link::Empty => return Err(WrongRange),
            Link::Inline(raw) => raw.clone(),
            Link::Hash(hash, _) => match self.proof.get(hash) {
                Some(raw) => raw.to_vec(),
                None => return Err(WrongRange),
            },
        };
        let is_whole = match decode_node(&raw)? {
            Node::Leaf(rest, value, _) => self.check_leaf(&joined(path, &rest), &value, entries)?,
            Node::Extension(part, next) => {
                let path = joined(path, &part);
                for entry in entries {
                    if !entry.path.starts_with(&path) {
                        return Err(WrongRange);
                    }
                }
                self.go(&next, &path, entries)?
            }
            Node::Branch(links) => {
                if depth == self.start.len() {
                    return Err(WrongRange);
                }
                let mut is_whole = true;
                let mut at = 0;
                for (nibble, next) in links.iter().enumerate() {
                    let first = at;
                    while at < entries.len() && entries[at].path[depth] as usize == nibble {
                        at += 1;
                    }
                    let path = joined(path, &[nibble as u8]);
                    if !self.go(next, &path, &entries[first..at])? {
                        is_whole = false;
                    }
                }
                is_whole
            }
        };
        if let Link::Hash(hash, _) = link {
            if is_whole {
                self.whole.push((*hash, raw));
            } else {
                self.partial.push((*hash, raw));
            }
        }
        Ok(is_whole)
    }

    /// The same for a leaf, which has the key `path`.
    fn check_leaf(
        &mut self,
        path: &[u8],
        value: &[u8],
        entries: &[Entry],
    ) -> Result<bool, WrongRange> {
        if path.len() != self.start.len() {
            return Err(WrongRange);
        }
        let is_after = self.end.as_ref().is_some_and(|end| path > &end[..]);
        if is_after || path < &self.start[..] {
            if !entries.is_empty() {
                return Err(WrongRange);
            }
            if is_after {
                self.has_more = true;
            }
            return Ok(false);
        }
        if entries.len() != 1 || entries[0].path != path || entries[0].value != value {
            return Err(WrongRange);
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::EMPTY_ROOT;

    type Entries = Vec<(Vec<u8>, Vec<u8>)>;

    struct Random(u64);

    impl Random {
        fn below(&mut self, limit: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % limit as u64) as usize
        }

        fn key(&mut self, mask: u8) -> Vec<u8> {
            (0..3).map(|_| self.below(256) as u8 & mask).collect()
        }
    }

    /// A trie with some entries. Keys that differ in few bits make every shape of node,
    /// and short values put nodes into others.
    fn trie(random: &mut Random, round: usize) -> (Nodes, Hash, Entries, u8) {
        let mask = [0x11, 0x13, 0xf1, 0xff][round % 4];
        let mut entries = BTreeMap::new();
        for _ in 0..[1, 3, 20, 60][round / 4 % 4] {
            let size = [1, 2, 40][random.below(3)];
            entries.insert(random.key(mask), vec![random.below(255) as u8 + 1; size]);
        }
        let entries: Entries = entries.into_iter().collect();
        let mut nodes = Nodes::new();
        let root = nodes.update(&EMPTY_ROOT, entries.clone()).unwrap();
        (nodes, root, entries, mask)
    }

    /// What an honest node answers: up to `most` entries from `start` on, and the proof.
    fn answer(nodes: &mut Nodes, root: &Hash, start: &[u8], most: usize) -> (Entries, Entries) {
        let mut walk = Walk::new(root, start);
        let mut entries = Vec::new();
        while entries.len() < most {
            match walk.next(nodes).unwrap() {
                Some(entry) => entries.push(entry),
                None => break,
            }
        }
        let mut proof = Vec::new();
        let mut ends = vec![start.to_vec()];
        ends.extend(entries.last().map(|last| last.0.clone()));
        for end in ends {
            for raw in nodes.proof(root, &end).unwrap() {
                proof.push((Vec::new(), raw));
            }
        }
        (entries, proof)
    }

    fn raws(proof: &Entries) -> Vec<Vec<u8>> {
        proof.iter().map(|(_, raw)| raw.clone()).collect()
    }

    /// Whether a statement about a range is true.
    fn is_true(all: &Entries, start: &[u8], entries: &Entries, has_more: bool) -> bool {
        let end = entries.last().map(|last| last.0.clone());
        let mut expected = Vec::new();
        let mut more = false;
        for entry in all {
            if entry.0[..] < *start {
                continue;
            }
            match &end {
                Some(end) if entry.0 > *end => more = true,
                _ => expected.push(entry.clone()),
            }
        }
        expected == *entries && more == has_more
    }

    #[test]
    fn right_ranges() {
        let mut random = Random(0x1234_5678_9abc_def1);
        for round in 0..400 {
            let (mut nodes, root, all, mask) = trie(&mut random, round);
            for _ in 0..20 {
                let start = match random.below(4) {
                    0 => vec![0; 3],
                    1 => all[random.below(all.len())].0.clone(),
                    2 => random.key(mask),
                    _ => random.key(0xff),
                };
                let most = 1 + random.below(all.len() + 2);
                let (entries, proof) = answer(&mut nodes, &root, &start, most);
                let checked = check_range(&root, &start, &entries, &raws(&proof)).unwrap();
                assert!(is_true(&all, &start, &entries, checked.has_more));

                // Nothing is missing below those that are whole, and only below those.
                let mut whole = BTreeMap::new();
                for (hash, raw) in &checked.whole {
                    assert_eq!(keccak256(raw), *hash);
                    whole.insert(*hash, raw.clone());
                }
                let mut before = BTreeSet::new();
                for (hash, raw) in &checked.whole {
                    for link in links(raw) {
                        assert!(before.contains(&link), "below {hash:?}");
                    }
                    assert!(before.insert(*hash));
                }
                for (hash, raw) in &checked.partial {
                    assert_eq!(keccak256(raw), *hash);
                    assert!(entries.len() < all.len());
                }
                assert_eq!(whole.contains_key(&root), entries.len() == all.len());
            }
            // All of them need no proof.
            let checked = check_range(&root, &[0; 3], &all, &[]).unwrap();
            assert!(!checked.has_more);
            assert!(checked.whole.iter().any(|(hash, _)| *hash == root));
        }
    }

    /// The hashes in a node, also in those inside it.
    fn links(raw: &[u8]) -> Vec<Hash> {
        let mut out = Vec::new();
        // The way there doesn't matter, but for its length.
        for length in 0..6 {
            if let Ok(found) = below(raw, &vec![0; length], 3) {
                for one in found {
                    if let Below::Node(_, hash) = one {
                        out.push(hash);
                    }
                }
            }
        }
        out
    }

    /// Nobody can have a false statement taken for true, whatever they change.
    #[test]
    fn wrong_ranges() {
        let mut random = Random(0x0fed_cba9_8765_4321);
        let mut refused = [0; 10];
        for round in 0..20_000 {
            let (mut nodes, root, all, mask) = trie(&mut random, round);
            let start = [vec![0; 3], random.key(mask)][random.below(2)].clone();
            let most = 1 + random.below(all.len() + 1);
            let (mut entries, mut proof) = answer(&mut nodes, &root, &start, most);
            let count = entries.len();
            let mut raw_start = start.clone();
            let kind = random.below(10);
            match kind {
                // A gap, or an end that is left out.
                0 if count > 0 => {
                    entries.remove(random.below(count));
                }
                1 if count > 0 => {
                    let i = random.below(count);
                    let size = entries[i].1.len();
                    entries[i].1[random.below(size)] ^= 1 + random.below(255) as u8;
                }
                2 if count > 0 => {
                    let i = random.below(count);
                    entries[i].0[random.below(3)] ^= 1 << random.below(8);
                }
                3 if count > 1 => {
                    let i = random.below(count - 1);
                    entries.swap(i, i + 1);
                }
                4 => {
                    let i = random.below(count + 1);
                    entries.insert(i, (random.key(mask), vec![7]));
                }
                5 => {
                    proof.remove(random.below(proof.len()));
                }
                6 => {
                    let i = random.below(proof.len());
                    let size = proof[i].1.len();
                    proof[i].1[random.below(size)] ^= 1 << random.below(8);
                }
                7 => entries.clear(),
                8 => proof.clear(),
                // The answer to another question.
                _ => raw_start = random.key(0xff),
            }
            match check_range(&root, &raw_start, &entries, &raws(&proof)) {
                Ok(checked) => assert!(
                    is_true(&all, &raw_start, &entries, checked.has_more),
                    "kind {kind}"
                ),
                Err(_) => refused[kind] += 1,
            }
        }
        for count in refused {
            assert!(count > 100, "{refused:?}");
        }
    }

    /// Each kind of wrong answer by itself, in a trie where it has to be refused.
    #[test]
    fn each_wrong_range() {
        let mut nodes = Nodes::new();
        let mut all = Vec::new();
        for i in 1..200u8 {
            all.push((keccak256(&[i]).to_vec(), vec![i; 33]));
        }
        let root = nodes.update(&EMPTY_ROOT, all.clone()).unwrap();
        all.sort();
        let start = all[50].0.clone();
        let (entries, proof) = answer(&mut nodes, &root, &start, 100);
        let proof = raws(&proof);
        let is_right = |entries: &Entries| check_range(&root, &start, entries, &proof).is_ok();
        assert!(is_right(&entries));

        // Gaps at the start, in the middle, and one of many entries.
        assert!(!is_right(&entries[1..].to_vec()));
        for (first, count) in [(1, 1), (40, 1), (40, 30), (98, 1)] {
            let mut gap = entries.clone();
            gap.drain(first..first + count);
            assert!(!is_right(&gap), "{first}");
        }
        // The last one is left out. Either the proof doesn't fit, or it says that there
        // is more.
        let cut = entries[..99].to_vec();
        if let Ok(checked) = check_range(&root, &start, &cut, &proof) {
            assert!(checked.has_more);
        }
        for i in [0, 50, 99] {
            let mut changed = entries.clone();
            changed[i].1[7] ^= 1;
            assert!(!is_right(&changed), "{i}");
            let mut empty = entries.clone();
            empty[i].1.clear();
            assert!(!is_right(&empty), "{i}");
        }
        for (a, b) in [(0, 1), (30, 60), (98, 99)] {
            let mut swapped = entries.clone();
            swapped.swap(a, b);
            assert!(!is_right(&swapped));
            // The right order of the keys, with the values of others.
            let value = std::mem::take(&mut swapped[a].1);
            swapped[a] = (entries[a].0.clone(), value);
            swapped[b].0 = entries[b].0.clone();
            assert!(!is_right(&swapped));
        }
        let mut twice = entries.clone();
        twice.insert(10, entries[10].clone());
        assert!(!is_right(&twice));
        // Nothing can be left out by saying that there is nothing.
        assert!(!is_right(&Vec::new()));
        assert!(check_range(&root, &start, &entries, &[]).is_err());
        assert!(check_range(&root, &start, &Vec::new(), &[]).is_err());

        // After the last one there is nothing, which the way there proves.
        let mut end = all[198].0.clone();
        end[31] ^= 1;
        let end = std::cmp::max(end, all[198].0.clone());
        let start = if end == all[198].0 {
            vec![0xff; 32]
        } else {
            end
        };
        let (none, proof) = answer(&mut nodes, &root, &start, 10);
        assert!(none.is_empty());
        let checked = check_range(&root, &start, &none, &raws(&proof)).unwrap();
        assert!(!checked.has_more);
        // But not for one before it.
        let (_, proof) = answer(&mut nodes, &root, &all[198].0, 10);
        assert!(check_range(&root, &all[198].0, &none, &raws(&proof)).is_err());

        // Ends of other lengths, and a trie with nothing.
        assert!(check_range(&root, &[0; 31], &entries, &raws(&proof)).is_err());
        assert!(check_range(&EMPTY_ROOT, &[0; 32], &none, &[]).is_ok());
        assert!(check_range(&EMPTY_ROOT, &[0; 32], &entries, &[]).is_err());
        let many = vec![vec![0x80]; MOST_PROOF + 1];
        assert!(check_range(&root, &start, &entries, &many).is_err());
    }

    #[test]
    fn nodes_by_their_ways() {
        let mut random = Random(0x1111_2222_3333_4444);
        for round in 0..200 {
            let (mut nodes, root, all, _) = trie(&mut random, round);
            // Down from the root, each node is where the one above says.
            let mut left = vec![(Vec::new(), root)];
            let mut values = Vec::new();
            while let Some((path, hash)) = left.pop() {
                let mut reads = 0;
                let raw = nodes.node_at(&root, &path, &mut reads).unwrap().unwrap();
                assert_eq!(keccak256(&raw), hash);
                assert!(reads > 0 && reads <= path.len() + 1);
                assert_eq!(read_path(&write_path(&path)), Some(path.clone()));
                for one in below(&raw, &path, 3).unwrap() {
                    match one {
                        Below::Node(path, hash) => left.push((path, hash)),
                        Below::Value(key, value) => values.push((key, value)),
                    }
                }
                let mut longer = path.clone();
                longer.extend_from_slice(&[0; 9]);
                assert_eq!(nodes.node_at(&root, &longer, &mut reads), Ok(None));
                // With keys of another length, some leaf doesn't fit.
                assert!(below(&raw, &path, 3).is_ok());
            }
            values.sort();
            assert_eq!(values, all);
        }
        assert_eq!(read_path(&[]), None);
        assert_eq!(read_path(&[0x40]), None);
        assert_eq!(read_path(&[0x1a, 0xbc]), Some(vec![10, 11, 12]));
    }
}
