// What a state on disk still lacks, when only parts of it have come.
//
// A node goes to the disk only after all that is below it: the nodes, and for an account
// also its storage and its code. So if a node is there, nothing is missing below it, and
// only the others have to be looked at, from the root down.

use std::collections::BTreeMap;

use evm::{EMPTY_CODE_HASH, Hash, parts_of};
use trie::{Below, EMPTY_ROOT, TrieError, below};

/// Nodes or codes, with their hashes.
pub type Parts = Vec<(Hash, Vec<u8>)>;

/// Where something belongs.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Part {
    Accounts,
    /// The storage of the account with this hash.
    Storage(Hash),
    Code,
}

/// Something that isn't known to be here.
#[derive(Clone, Debug)]
pub struct Missing {
    pub part: Part,
    /// The way there from the root of its trie, as nibbles.
    pub path: Vec<u8>,
    pub hash: Hash,
    /// What waits for it.
    above: Option<u64>,
}

/// A node that is here, but not all that is below it.
struct Open {
    missing: usize,
    above: Option<u64>,
    hash: Hash,
    raw: Vec<u8>,
}

pub struct Healer {
    /// What nobody looks for yet. The last one is next, so the deepest come first and
    /// there are never many.
    left: Vec<Missing>,
    /// How many somebody is looking for.
    taken: usize,
    open: BTreeMap<u64, Open>,
    next: u64,
    /// What is complete and has to go to the disk, in this order.
    nodes: Parts,
    codes: Parts,
}

impl Healer {
    /// For all that is below the root of a state or of some storage.
    pub fn new(part: Part, root: Hash) -> Healer {
        let mut healer = Healer {
            left: Vec::new(),
            taken: 0,
            open: BTreeMap::new(),
            next: 0,
            nodes: Vec::new(),
            codes: Vec::new(),
        };
        if root != EMPTY_ROOT {
            healer.left.push(Missing {
                part,
                path: Vec::new(),
                hash: root,
                above: None,
            });
        }
        healer
    }

    /// Whether nothing is missing any more, once the complete ones are on the disk.
    pub fn is_done(&self) -> bool {
        self.left.is_empty() && self.taken == 0
    }

    /// Up to `most` that somebody should look for now. Each has to go to one of the next
    /// three functions.
    pub fn take(&mut self, most: usize) -> Vec<Missing> {
        let count = std::cmp::min(most, self.left.len());
        self.taken += count;
        self.left.split_off(self.left.len() - count)
    }

    /// Nobody had it now.
    pub fn give_back(&mut self, missing: Missing) {
        self.taken -= 1;
        self.left.push(missing);
    }

    /// It is on the disk already.
    pub fn has(&mut self, missing: &Missing) {
        self.taken -= 1;
        self.close(missing.above);
    }

    /// It has come. Whoever calls this has checked its hash.
    pub fn add(&mut self, missing: Missing, raw: Vec<u8>) -> Result<(), TrieError> {
        self.taken -= 1;
        if missing.part == Part::Code {
            self.codes.push((missing.hash, raw));
            self.close(missing.above);
            return Ok(());
        }
        let id = self.next;
        self.next += 1;
        let before = self.left.len();
        for one in below(&raw, &missing.path, 32)? {
            match one {
                Below::Node(path, hash) => self.look_for(missing.part, path, hash, id),
                Below::Value(key, value) if missing.part == Part::Accounts => {
                    let (root, code) = parts_of(&value)?;
                    let mut account = [0; 32];
                    account.copy_from_slice(&key);
                    if root != EMPTY_ROOT {
                        self.look_for(Part::Storage(account), Vec::new(), root, id);
                    }
                    if code != EMPTY_CODE_HASH {
                        self.look_for(Part::Code, Vec::new(), code, id);
                    }
                }
                Below::Value(_, _) => (),
            }
        }
        let count = self.left.len() - before;
        if count == 0 {
            self.nodes.push((missing.hash, raw));
            self.close(missing.above);
        } else {
            let open = Open {
                missing: count,
                above: missing.above,
                hash: missing.hash,
                raw,
            };
            self.open.insert(id, open);
        }
        Ok(())
    }

    fn look_for(&mut self, part: Part, path: Vec<u8>, hash: Hash, above: u64) {
        self.left.push(Missing {
            part,
            path,
            hash,
            above: Some(above),
        });
    }

    /// Notes that a node lacks one thing less, and so on up.
    fn close(&mut self, mut above: Option<u64>) {
        while let Some(id) = above {
            match self.open.get_mut(&id) {
                Some(open) if open.missing > 1 => {
                    open.missing -= 1;
                    return;
                }
                _ => (),
            }
            match self.open.remove(&id) {
                Some(open) => {
                    self.nodes.push((open.hash, open.raw));
                    above = open.above;
                }
                None => return,
            }
        }
    }

    /// What has become complete since the last time: nodes, and codes. They have to go to
    /// the disk together.
    pub fn complete(&mut self) -> (Parts, Parts) {
        (
            std::mem::take(&mut self.nodes),
            std::mem::take(&mut self.codes),
        )
    }

    /// The nodes that have come and still lack something. Another state may have them too.
    pub fn rest(&mut self) -> Parts {
        let mut out = Vec::with_capacity(self.open.len());
        for (_, open) in std::mem::take(&mut self.open) {
            out.push((open.hash, open.raw));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use hashes::keccak256;
    use trie::Nodes;

    use super::*;

    struct Random(u64);

    impl Random {
        fn below(&mut self, limit: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % limit as u64) as usize
        }
    }

    fn list(strings: &[&[u8]]) -> Vec<u8> {
        let mut fields = Vec::new();
        for string in strings {
            rlp::put_bytes(&mut fields, string);
        }
        let mut out = Vec::new();
        rlp::put_list(&mut out, &fields);
        out
    }

    /// A state in which some accounts have storage, code, or the same of it as others.
    fn state(random: &mut Random, nodes: &mut Nodes, codes: &mut BTreeMap<Hash, Vec<u8>>) -> Hash {
        let mut accounts = Vec::new();
        for i in 0..1 + random.below(300) {
            let mut slots = Vec::new();
            for j in 0..[0, 0, 1, 40][random.below(4)] {
                let key = keccak256(&[j as u8, random.below(2) as u8]);
                slots.push((key.to_vec(), vec![7; 1 + random.below(33)]));
            }
            slots.sort();
            slots.dedup_by(|a, b| a.0 == b.0);
            let storage = nodes.update(&EMPTY_ROOT, slots).unwrap();
            let mut hash = EMPTY_CODE_HASH;
            if random.below(2) == 0 {
                let code = vec![random.below(50) as u8; 60];
                hash = keccak256(&code);
                codes.insert(hash, code);
            }
            let account = list(&[&[], &[1 + random.below(100) as u8], &storage, &hash]);
            accounts.push((keccak256(&(i as u64).to_be_bytes()).to_vec(), account));
        }
        accounts.sort();
        nodes.update(&EMPTY_ROOT, accounts).unwrap()
    }

    /// All that is right below a node, or nothing if it is a code.
    fn all_below(part: Part, raw: &[u8], path: &[u8]) -> Vec<(Part, Vec<u8>, Hash)> {
        let mut out = Vec::new();
        if part == Part::Code {
            return out;
        }
        for one in below(raw, path, 32).unwrap() {
            match one {
                Below::Node(path, hash) => out.push((part, path, hash)),
                Below::Value(key, value) if part == Part::Accounts => {
                    let (root, code) = parts_of(&value).unwrap();
                    if root != EMPTY_ROOT {
                        let account = key[..].try_into().unwrap();
                        out.push((Part::Storage(account), Vec::new(), root));
                    }
                    if code != EMPTY_CODE_HASH {
                        out.push((Part::Code, Vec::new(), code));
                    }
                }
                Below::Value(_, _) => (),
            }
        }
        out
    }

    /// Whatever comes first, nothing goes to the disk before all that is below it, and at
    /// the end all of it is there. Then the next state only needs what is new.
    #[test]
    fn writes_from_the_bottom_up() {
        let mut random = Random(0x1357_9bdf_0246_8ace);
        for _ in 0..40 {
            let mut disk: BTreeSet<Hash> = BTreeSet::new();
            let mut nodes = Nodes::new();
            let mut codes = BTreeMap::new();
            for _ in 0..2 {
                let root = state(&mut random, &mut nodes, &mut codes);
                let mut healer = Healer::new(Part::Accounts, root);
                let mut paths = BTreeMap::new();
                while !healer.is_done() {
                    for one in healer.take(1 + random.below(50)) {
                        paths.insert(one.hash, (one.part, one.path.clone()));
                        if disk.contains(&one.hash) {
                            healer.has(&one);
                        } else if random.below(4) == 0 {
                            healer.give_back(one);
                        } else if one.part == Part::Code {
                            let code = codes[&one.hash].clone();
                            healer.add(one, code).unwrap();
                        } else {
                            let found = nodes.node_at(&one.hash, &[], &mut 0);
                            healer.add(one, found.unwrap().unwrap()).unwrap();
                        }
                    }
                    if random.below(3) == 0 {
                        write(&mut healer, &mut disk, &paths);
                    }
                }
                write(&mut healer, &mut disk, &paths);
                assert!(healer.rest().is_empty());
                assert!(disk.contains(&root));
            }
        }
    }

    fn write(
        healer: &mut Healer,
        disk: &mut BTreeSet<Hash>,
        paths: &BTreeMap<Hash, (Part, Vec<u8>)>,
    ) {
        let (nodes, codes) = healer.complete();
        for (hash, _) in codes {
            disk.insert(hash);
        }
        for (hash, raw) in nodes {
            let (part, path) = &paths[&hash];
            for (_, _, hash) in all_below(*part, &raw, path) {
                assert!(disk.contains(&hash));
            }
            disk.insert(hash);
        }
    }
}
