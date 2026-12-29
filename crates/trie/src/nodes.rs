// Tries of which maybe only some nodes are known.
//
// The nodes are kept by their hashes, and a trie is named by its root. A change
// adds the nodes of a new trie and leaves the old one as it is. Each node that
// is on the way to a key has to be known, and also one next to it, if a removal
// merges the two.
//
// Nodes can also be on disk, with all those below them. Then only the others are in
// memory, with a few of those that were read last.
//
// A node on disk can have places after its encoding, 8 bytes for each hash in it, or for the
// root of an account's storage. They say where the nodes with those hashes are, or are zero.
// With them, one read is enough for a node, since nobody has to look for its place. But a
// place may be out of date, so whoever looks there checks the hash, and otherwise looks for it.
// Nobody outside sees these places, and nodes from outside can't have any.
//
// All keys of a trie must have the same length, so no value sits in a branch.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Range;
use std::sync::Arc;

use disk::{Disk, View};
use flat::{Asker, Flat};
use hashes::keccak256;
use rlp::{Reader, RlpError};
use threads::{Crew, Work, processors, share_out};

use crate::codec::put_places;
pub(crate) use crate::codec::{joined, shared};
use crate::map::{AllNodes, Digits, FEWEST_TOGETHER, Layers, NodeMap};
use crate::wire::encode as encode_node;
use crate::{Entry, codec, nibbles, wire};
use crate::{access, rewrite};

#[rustfmt::skip]
#[cfg(not(cargo_build))]
mod change;
#[cfg(cargo_build)]
mod change {
    include!(concat!(env!("OUT_DIR"), "/change.rs"));
}

type Hash = [u8; 32];

/// The root of a trie with no entries.
pub const EMPTY_ROOT: Hash = [
    0x56, 0xe8, 0x1f, 0x17, 0x1b, 0xcc, 0x55, 0xa6, 0xff, 0x83, 0x45, 0xe6, 0x92, 0xc0, 0xf8, 0x6e,
    0x5b, 0x48, 0xe0, 0x1b, 0x99, 0x6c, 0xad, 0xc0, 0x01, 0x62, 0x2f, 0xb5, 0xe3, 0x63, 0xb4, 0x21,
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TrieError {
    /// The node with this hash is needed, but isn't known.
    Missing(Hash),
    /// A node isn't encoded as it should be.
    Node,
    /// The disk can't be read, or is damaged.
    Disk,
}

impl From<RlpError> for TrieError {
    fn from(_: RlpError) -> TrieError {
        TrieError::Node
    }
}

/// Where on disk the node with some hash was once, or zero. It is no part of what a link is.
#[derive(Clone, Copy, Default, Debug)]
pub(crate) struct Near(pub(crate) u64);

impl PartialEq for Near {
    fn eq(&self, _: &Near) -> bool {
        true
    }
}

impl Eq for Near {}

/// Where the roots of some tries are on disk.
#[derive(Clone, Debug, Default)]
pub struct Roots(HashMap<Hash, Near>);

impl Roots {
    fn insert(&mut self, root: Hash, near: Near) {
        if self.0.len() >= MOST_ROOTS {
            self.0.clear();
        }
        self.0.insert(root, near);
    }

    pub fn add(&mut self, others: Roots) {
        if self.0.len() + others.0.len() > MOST_ROOTS {
            self.0.clear();
        }
        self.0.extend(others.0);
    }
}

/// What a node has in the place of one below it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum Link {
    Empty,
    Hash(Hash, Near),
    /// The whole node, if its encoding is shorter than a hash.
    Inline(Vec<u8>),
}

/// A node, with nibbles for paths.
pub(crate) enum Node {
    /// The value can have the root of another trie. Then this is where that is.
    Leaf(Vec<u8>, Vec<u8>, Near),
    Extension(Vec<u8>, Link),
    /// A link for each nibble.
    Branch(Vec<Link>),
}

pub(crate) enum Step {
    Miss,
    Found(Vec<u8>, Near),
    /// Next reference, nibbles consumed, whether a branch is required.
    Descend(Link, usize, bool),
    Bad,
}

/// Takes the next place.
fn next_place(places: &mut &[u8]) -> Result<Near, TrieError> {
    let (first, rest) = places.split_first_chunk::<8>().ok_or(TrieError::Node)?;
    *places = rest;
    Ok(Near(u64::from_le_bytes(*first)))
}

/// A wire node must occupy the whole input.
pub(crate) fn decode_node(raw: &[u8]) -> Result<Node, TrieError> {
    wire::strict(raw).ok_or(TrieError::Node)
}

/// Parse the same list as on the wire. Positions after it are allowed
/// only on this path, one word per hash (or a leaf's storage root).
fn decode_with_size(raw: &[u8]) -> Result<(Node, usize), TrieError> {
    let (mut node, size) = wire::parse(raw).ok_or(TrieError::Node)?;
    let mut places = &raw[size..];
    if !places.is_empty() {
        match &mut node {
            Node::Leaf(_, _, near) | Node::Extension(_, Link::Hash(_, near)) => {
                *near = next_place(&mut places)?;
            }
            Node::Extension(_, _) => return Err(TrieError::Node),
            Node::Branch(links) => {
                for link in links {
                    if let Link::Hash(_, near) = link {
                        *near = next_place(&mut places)?;
                    }
                }
            }
        }
        if !places.is_empty() {
            return Err(TrieError::Node);
        }
    }
    Ok((node, size))
}

pub(crate) fn decode_held(raw: &[u8]) -> Result<Node, TrieError> {
    Ok(decode_with_size(raw)?.0)
}

/// A node without the places after it.
pub(crate) fn plain(raw: &[u8]) -> &[u8] {
    match raw.first() {
        Some(0xc0..=0xfa) => codec::canonical(raw),
        // Arbitrary code and inputs larger than a disk piece retain the
        // general RLP reader's behavior.
        _ => Reader::new(raw).raw().unwrap_or(raw),
    }
}

/// A node with these places after it, one for each hash in it, instead of those that it has.
pub fn with_places(raw: &[u8], places: &[u64]) -> Vec<u8> {
    let mut out = plain(raw).to_vec();
    put_places(&mut out, places);
    out
}

/// The same with those places that a disk has in memory.
pub fn with_known_places(raw: &[u8], disk: &Disk, root_of: RootOf) -> Result<Vec<u8>, TrieError> {
    let (hashes, values) = parts_below(raw)?;
    let mut places = Vec::with_capacity(hashes.len());
    for (hash, _) in &hashes {
        places.push(disk.recall(hash));
    }
    if let ([], [(value, _)]) = (hashes.as_slice(), values.as_slice()) {
        // Other values have no root.
        if let Ok(root) = root_of(value) {
            if root != EMPTY_ROOT {
                places.push(disk.recall(&root));
            }
        }
    }
    Ok(with_places(raw, &places))
}

/// What has this hash, which can also be code, from what a disk has under it.
pub fn without_places(hash: &Hash, mut raw: Vec<u8>) -> Vec<u8> {
    let size = plain(&raw).len();
    // Code can look like a node with places after it.
    if size < raw.len() && keccak256(&raw) != *hash {
        raw.truncate(size);
    }
    raw
}

/// The hashes of the nodes right below one that can have places after it, and the values there.
/// Each has the place that belongs to it.
#[allow(clippy::type_complexity)]
pub fn parts_below(raw: &[u8]) -> Result<(Vec<(Hash, u64)>, Vec<(Vec<u8>, u64)>), TrieError> {
    let (mut hashes, mut values) = (Vec::new(), Vec::new());
    // Short nodes are inside others.
    let mut inside = vec![decode_held(raw)?];
    while let Some(node) = inside.pop() {
        let links = match node {
            Node::Leaf(_, value, near) => {
                values.push((value, near.0));
                continue;
            }
            Node::Extension(_, next) => vec![next],
            Node::Branch(all) => all,
        };
        for link in links {
            match link {
                Link::Empty => (),
                Link::Hash(hash, near) => hashes.push((hash, near.0)),
                Link::Inline(raw) => inside.push(decode_node(&raw)?),
            }
        }
    }
    Ok((hashes, values))
}

/// One stored state node and its inline descendants. Hashed children
/// carry their position hint, depth and whether an extension requires a branch.
#[derive(Default)]
pub struct StateLinks {
    pub hashes: Vec<(Hash, u64, usize, bool)>,
    pub values: Vec<(Vec<u8>, u64)>,
    pub branch: bool,
}

/// Check the shape of a secure account or storage trie (64 nibbles per
/// key). A short encoded child must be inline, except at a trie root.
pub fn state_links(raw: &[u8], depth: usize, branch: bool) -> Result<StateLinks, TrieError> {
    let (root, size) = decode_with_size(raw)?;
    if depth > 64 || (depth != 0 && codec::inline(size)) {
        return Err(TrieError::Node);
    }
    let mut out = StateLinks {
        hashes: Vec::new(),
        values: Vec::new(),
        branch: matches!(root, Node::Branch(_)),
    };
    let mut inside = vec![(root, depth, branch)];
    while let Some((node, at, needs_branch)) = inside.pop() {
        if needs_branch && !matches!(node, Node::Branch(_)) {
            return Err(TrieError::Node);
        }
        let (links, next, extension) = match node {
            Node::Leaf(path, value, near) => {
                if path.len() != 64 - at {
                    return Err(TrieError::Node);
                }
                out.values.push((value, near.0));
                continue;
            }
            Node::Extension(path, link) => {
                if path.len() >= 64 - at {
                    return Err(TrieError::Node);
                }
                (vec![link], at + path.len(), true)
            }
            Node::Branch(links) => {
                if at == 64 || links.iter().filter(|link| **link != Link::Empty).count() < 2 {
                    return Err(TrieError::Node);
                }
                (links, at + 1, false)
            }
        };
        for link in links {
            match link {
                Link::Empty => (),
                Link::Hash(hash, near) => out.hashes.push((hash, near.0, next, extension)),
                Link::Inline(raw) => inside.push((decode_node(&raw)?, next, extension)),
            }
        }
    }
    Ok(out)
}

/// Whether some bytes are the encoding of a node.
pub fn is_node(raw: &[u8]) -> bool {
    decode_node(raw).is_ok()
}

/// Puts the places that a node knows after it, one for each hash in it, if it knows any.
fn put_known(out: &mut Vec<u8>, node: &Node) {
    let links = match node {
        Node::Leaf(_, _, near) => return put_places(out, &[near.0]),
        Node::Extension(_, link) => std::slice::from_ref(link),
        Node::Branch(links) => links,
    };
    let (mut places, mut count) = ([0; 16], 0);
    for link in links {
        if let Link::Hash(_, near) = link {
            places[count] = near.0;
            count += 1;
        }
    }
    put_places(out, &places[..count]);
}

pub(crate) fn link_to(root: &Hash) -> Link {
    if *root == EMPTY_ROOT {
        Link::Empty
    } else {
        Link::Hash(*root, Near::default())
    }
}

/// How many nodes from the disk stay in memory at most.
const CACHE_SIZE: usize = 1 << 18;
/// The same for a thread that has them for one block.
const SMALL_CACHE_SIZE: usize = 1 << 9;

/// A trie of which several threads change some parts, one for each first nibble of a key.
#[derive(Debug)]
pub struct Opened {
    link: Link,
    /// Nothing if it doesn't begin with a branch. Then only `update` can change it.
    links: Option<Vec<Link>>,
    /// How many bytes its keys have.
    size: usize,
}

impl Opened {
    pub fn has_parts(&self) -> bool {
        self.links.is_some()
    }
}

/// What `change_part` has made of one part.
#[derive(Debug)]
pub struct Part {
    nibble: usize,
    link: Link,
}

/// The root of the trie that belongs to a value, such as an account's storage.
pub type RootOf = fn(&[u8]) -> Result<Hash, TrieError>;

/// Of how many roots the places stay in memory at most.
const MOST_ROOTS: usize = 1 << 12;

/// Keys with their new values.
pub type Changes = Vec<(Vec<u8>, Vec<u8>)>;

fn sorted(changes: Changes, part: Option<(usize, usize)>) -> Result<Vec<Entry>, TrieError> {
    let (size, nibble) = match part {
        Some((size, d)) => (size, Some(d)),
        None => (changes.first().map_or(0, |(key, _)| key.len()), None),
    };
    let mut sorted = BTreeMap::new();
    for (key, value) in changes {
        if !codec::fits(&key, size, nibble) {
            return Err(TrieError::Node);
        }
        sorted.insert(nibbles(&key), value);
    }
    let mut entries = Vec::with_capacity(sorted.len());
    for (path, value) in sorted {
        entries.push(Entry { path, value });
    }
    Ok(entries)
}

const MOST_THREADS: usize = 16;
/// How many nodes may be apart from the others in memory. Then somebody has to wait until they are
/// together.
const MOST_LATE: usize = 1 << 16;
/// So few of them take no time worth a word.
const FEW_LATE: usize = 1 << 11;
/// How many changes are worth another thread.
const CHANGES_PER_THREAD: usize = 24;

/// A witness needs a node read before it was rebuilt, even if the same
/// encoding was later added to memory for the first time.
#[derive(Debug)]
enum FirstUse {
    Read,
    Added,
}

/// Nodes of any number of tries.
#[derive(Debug, Default)]
pub struct Nodes {
    /// Those that aren't on disk, or not for sure. Other threads may have them too.
    encoded: Arc<AllNodes>,
    /// Those that have come while another thread had the others, since a copy of all takes long.
    /// None is in both.
    late: Layers,
    /// Those that this thread has added, if `encoded` is another one's.
    own: Option<NodeMap>,
    disk: Option<Disk>,
    /// What somebody else has on disk.
    view: Option<View>,
    /// The last node from the disk for each value of some bits of the hash.
    cache: Vec<Option<Cached>>,
    /// How many times the disk has made way for a copy.
    moves: u32,
    /// Those that have come during the trial under way.
    added: Option<Vec<Hash>>,
    /// The first use of each hash while collecting a witness.
    used: Option<BTreeMap<Hash, FirstUse>>,
    /// Those that have come since `start_forgetting`, also if they were here already.
    touched: Option<HashSet<Hash>>,
    /// Where the roots of some tries are, which values of others have said.
    roots: Roots,
    /// What has the values of the tries too, for whoever doesn't need the nodes.
    flat: Option<Asker>,
    /// Threads that wait for work, if there are any. A copy doesn't have them.
    crew: Option<Arc<Crew>>,
}

/// A node authenticated on the way in from disk.
#[derive(Clone, Debug)]
pub(super) struct Cached {
    pub(super) hash: [u8; 32],
    /// The disk generation at which these position hints were valid.
    pub(super) moves: u32,
    pub(super) raw: Vec<u8>,
}

/// The nodes in memory at one time, before the disk makes way for a copy.
#[derive(Debug)]
pub struct Moving {
    encoded: Arc<AllNodes>,
}

impl Moving {
    /// Makes the same nodes without places. There can be a million of them, so this doesn't
    /// need the nodes themselves, and others can use them meanwhile.
    pub fn run(self) -> Result<Moved, TrieError> {
        let values = values_in(self.encoded.values())?;
        let mut now = AllNodes::with_capacity(self.encoded.len());
        for (hash, raw) in self.encoded.iter() {
            now.add(*hash, plain(raw).to_vec());
        }
        Ok(Moved {
            before: self.encoded,
            now: Arc::new(now),
            values,
        })
    }
}

/// What `Moving` has made. After `Nodes::forget_places`, this has the nodes as they were. It
/// takes long to let go of them too.
#[derive(Debug)]
pub struct Moved {
    before: Arc<AllNodes>,
    now: Arc<AllNodes>,
    values: Vec<Vec<u8>>,
}

impl Moved {
    /// The values of all leaves.
    pub fn values(&self) -> &[Vec<u8>] {
        &self.values
    }
}

/// The values of the leaves among some nodes.
fn values_in<'a, I>(all: I) -> Result<Vec<Vec<u8>>, TrieError>
where
    I: Iterator<Item = &'a Vec<u8>>,
{
    let mut values = Vec::new();
    for raw in all {
        let raw = plain(raw);
        // Most nodes are branches, which have more than two items.
        let mut items = Reader::of_list(raw)?;
        items.raw()?;
        items.raw()?;
        if items.is_empty() {
            if let Node::Leaf(_, value, _) = decode_node(raw)? {
                values.push(value);
            }
        }
    }
    Ok(values)
}

/// Takes the places off all of these.
fn strip(all: &mut AllNodes) {
    for raw in all.values_mut() {
        let size = plain(raw).len();
        raw.truncate(size);
    }
}

/// The nodes in memory at one time, to find those that tries still need.
#[derive(Debug)]
pub struct Reach {
    encoded: Arc<AllNodes>,
    late: Layers,
    has_disk: bool,
    /// Those that are on the disk by now.
    written: HashSet<Hash>,
    reached: AllNodes,
}

impl Reach {
    /// Takes nodes for those of the disk, with all below them.
    pub fn leave_out(&mut self, written: Vec<Hash>) {
        self.written.extend(written);
    }

    /// Goes through the nodes of a trie that are here, and returns the values in those that
    /// it hadn't reached before.
    pub fn reach(&mut self, root: &Hash) -> Result<Vec<Vec<u8>>, TrieError> {
        let mut values = Vec::new();
        let mut links = vec![link_to(root)];
        while let Some(link) = links.pop() {
            let node = match &link {
                Link::Empty => continue,
                Link::Inline(raw) => decode_node(raw)?,
                Link::Hash(hash, _) => {
                    if self.reached.contains_key(hash) || self.written.contains(hash) {
                        continue;
                    }
                    match self.encoded.get(hash).or_else(|| self.late.get(hash)) {
                        Some(raw) => {
                            self.reached.add(*hash, raw.clone());
                            decode_held(raw)?
                        }
                        None if self.has_disk => continue,
                        None => return Err(TrieError::Missing(*hash)),
                    }
                }
            };
            match node {
                Node::Leaf(_, value, _) => values.push(value),
                Node::Extension(_, next) => links.push(next),
                Node::Branch(all) => links.extend(all),
            }
        }
        Ok(values)
    }

    /// Ends this. All that it hasn't reached can go.
    pub fn end(self) -> Reached {
        Reached {
            encoded: self.encoded,
            late: self.late,
            written: self.written,
            now: Arc::new(self.reached),
        }
    }
}

/// What `Reach` has found. After `Nodes::end_forgetting`, this has the nodes as they were. It
/// takes long to let go of them too.
#[derive(Debug)]
pub struct Reached {
    encoded: Arc<AllNodes>,
    late: Layers,
    written: HashSet<Hash>,
    now: Arc<AllNodes>,
}

/// A copy has only what is in memory.
impl Clone for Nodes {
    fn clone(&self) -> Nodes {
        Nodes {
            encoded: Arc::clone(&self.encoded),
            late: self.late.clone(),
            added: self.added.clone(),
            flat: self.flat.clone(),
            ..Nodes::new()
        }
    }
}

/// Makes tries of the nodes that another thread has, while that one does something else.
#[derive(Debug)]
pub struct Drafter {
    nodes: Nodes,
    before: Layers,
}

/// The nodes that a `Drafter` has made.
#[derive(Debug)]
pub struct Drafted {
    late: Layers,
    /// What `late` was in the nodes that it began with.
    before: Layers,
    touched: HashSet<Hash>,
}

impl Drafter {
    /// Begins with the nodes that `share` has given. That thread must not have added any.
    pub fn new(shared: &Nodes) -> Drafter {
        let mut nodes = shared.share_on();
        nodes.own = None;
        Drafter {
            before: nodes.late.clone(),
            nodes,
        }
    }

    pub fn nodes(&mut self) -> &mut Nodes {
        &mut self.nodes
    }

    /// What it has made so far. It can go on. Gives nothing if nobody can say any more which
    /// nodes those are.
    pub fn made(&self) -> Option<Drafted> {
        Some(Drafted {
            late: self.nodes.late.since(&self.before)?,
            before: self.before.clone(),
            touched: self.nodes.touched.clone().unwrap_or_default(),
        })
    }

    /// Does all changes, with some threads. A trie that has failed, or that this hasn't come to
    /// before `is_over`, has no new root.
    pub fn change(
        &mut self,
        tries: Vec<(Hash, Changes)>,
        threads: usize,
        is_over: &IsOver<'_>,
    ) -> Vec<Option<Hash>> {
        let nodes = &mut self.nodes;
        let count = tries.len();
        let Ok(plan) = nodes.plan(tries) else {
            return vec![None; count];
        };
        let results = Nodes::change_parts(nodes, &plan, threads, is_over);
        let roots = nodes.close_all(&plan, results);
        roots.into_iter().map(|root| root.ok().flatten()).collect()
    }
}

/// Says whether some work isn't needed any more.
pub type IsOver<'a> = dyn Fn() -> bool + Sync + 'a;

/// A trie that several threads change.
struct Changing {
    link: Link,
    /// The links of its first node, if each thread gets what is below one of them.
    links: Option<Vec<Link>>,
    entries: Vec<Entry>,
}

/// What one thread changes at a time.
struct ToChange {
    trie: usize,
    /// Which of the links it is below, if the trie has any.
    nibble: usize,
    /// Which of the entries these are.
    range: Range<usize>,
}

#[derive(Default)]
struct ChangePlan {
    tries: Vec<Changing>,
    parts: Vec<ToChange>,
}

impl ChangePlan {
    /// Does one of the parts. All that this adds comes with the result.
    fn change(&self, own: &mut Nodes, index: usize) -> Changed {
        let part = &self.parts[index];
        let trie = &self.tries[part.trie];
        let entries = &trie.entries[part.range.clone()];
        let link = match &trie.links {
            Some(links) => own.change(&links[part.nibble], entries, 1),
            None => own.change(&trie.link, entries, 0),
        };
        link.map(|link| (link, Digits::new(own.take_own())))
    }
}

/// The parts for the threads of a crew.
struct ChangeWork {
    shared: Nodes,
    plan: ChangePlan,
}

impl Work for ChangeWork {
    type Own = Nodes;
    type Done = Changed;

    fn start(&self) -> Nodes {
        self.shared.share_on()
    }

    fn piece(&self, own: &mut Nodes, index: usize) -> Changed {
        self.plan.change(own, index)
    }
}

type Changed = Result<(Link, Digits), TrieError>;

impl Nodes {
    pub fn new() -> Nodes {
        Nodes {
            encoded: Arc::new(AllNodes::new()),
            late: Layers::default(),
            own: None,
            disk: None,
            view: None,
            cache: Vec::new(),
            moves: 0,
            added: None,
            used: None,
            touched: None,
            roots: Roots::default(),
            flat: None,
            crew: None,
        }
    }

    /// Takes threads that wait for work, so that `update_all` needs no new ones.
    pub fn set_crew(&mut self, crew: &Arc<Crew>) {
        self.crew = Some(Arc::clone(crew));
    }

    pub fn crew(&self) -> Option<&Arc<Crew>> {
        self.crew.as_ref()
    }

    /// Takes a flat state with the values of these tries, or stops to use one.
    pub fn set_flat(&mut self, flat: Option<Asker>) {
        self.flat = flat;
    }

    pub fn flat(&self) -> Option<&Arc<Flat>> {
        self.flat.as_ref().map(Asker::flat)
    }

    /// The way to ask the flat state, unless somebody wants to know which nodes are read.
    pub fn asker(&mut self) -> Option<&mut Asker> {
        match self.used {
            Some(_) => None,
            None => self.flat.as_mut(),
        }
    }

    /// Whether somebody wants the values from the tries too, to compare them.
    pub fn is_checked(&self) -> bool {
        self.flat
            .as_ref()
            .is_some_and(|asker| asker.flat().is_checked())
    }

    /// Counts whether the flat state has had the right value, or none.
    pub fn compare(&self, found: Option<bool>) {
        if let Some(asker) = &self.flat {
            asker.flat().count(found);
        }
    }

    /// Whether all that comes now goes away again.
    pub fn is_trial(&self) -> bool {
        self.added.is_some()
    }

    /// The nodes on a disk.
    pub fn on(disk: Disk) -> Nodes {
        let mut nodes = Nodes::new();
        nodes.set_disk(disk);
        nodes
    }

    /// Only what somebody else has on disk.
    pub fn seen(view: View) -> Nodes {
        let mut nodes = Nodes::new();
        nodes.view = Some(view);
        nodes
    }

    /// The same nodes for another thread, as they are now. What that one adds stays there. It
    /// can't share them once more, since what others have on disk may have moved meanwhile.
    pub fn share(&self) -> Result<Nodes, String> {
        if self.own.is_some() {
            return Err(String::from("these nodes are another thread's"));
        }
        let mut nodes = self.clone();
        nodes.added = None;
        nodes.own = Some(NodeMap::default());
        nodes.touched = self.touched.as_ref().map(|_| HashSet::new());
        // Its cache comes with the first node that it reads from the disk. A block has many such
        // threads, and a larger cache for each of them took longer to make than it saved.
        if let Some(disk) = &self.disk {
            nodes.view = Some(disk.view());
        }
        Ok(nodes)
    }

    /// What `share` has given, for one more thread. This thread must not have added any.
    pub fn share_on(&self) -> Nodes {
        let mut nodes = self.clone();
        nodes.added = None;
        nodes.own = Some(NodeMap::default());
        nodes.touched = self.touched.as_ref().map(|_| HashSet::new());
        if let Some(view) = &self.view {
            nodes.view = Some(view.view());
        }
        nodes
    }

    /// What this thread has added to the nodes of another one.
    pub fn into_own(self) -> NodeMap {
        self.own.unwrap_or_default()
    }

    /// Adds what another thread has made of these nodes.
    pub fn add_own(&mut self, own: NodeMap) {
        self.make_way();
        for (hash, raw) in own {
            self.insert(hash, raw);
        }
    }

    /// Adds what several threads have made of these nodes, with their help if there is much.
    fn add_all(&mut self, made: Vec<Digits>) {
        self.make_way();
        let count: usize = made.iter().map(Digits::len).sum();
        let is_plain = self.added.is_none() && self.used.is_none() && self.touched.is_none();
        if let Some(crew) = &self.crew
            && is_plain
            && count >= FEWEST_TOGETHER
            && processors() > 1
        {
            self.late.add_together(made, &self.encoded, crew);
            return;
        }
        for (hash, raw) in made.into_iter().flat_map(Digits::into_all) {
            self.insert(hash, raw);
        }
    }

    /// Puts the nodes in memory together before others come, if it is time for that.
    fn make_way(&mut self) {
        // More than a few wait for `settle`, until there are too many.
        let count = self.late.len();
        let is_time = (1..FEW_LATE).contains(&count) || count >= MOST_LATE;
        if is_time && Arc::get_mut(&mut self.encoded).is_some() {
            self.join();
        }
    }

    /// Puts all nodes in memory together, unless another thread still has them. That takes a
    /// while after a block, so it is better if nobody waits then.
    pub fn settle(&mut self) {
        if self.late.is_empty() {
            return;
        }
        match Arc::get_mut(&mut self.encoded) {
            Some(_) => {
                self.join();
            }
            None => self.late.merge(),
        }
    }

    /// Takes the nodes that a drafter has made of these.
    pub fn adopt(&mut self, made: Drafted) {
        let is_plain = self.own.is_none() && self.added.is_none() && self.used.is_none();
        let since = self.late.since(&made.before);
        // Among these are nodes that were there already, and that no other trie may need.
        if let Some(touched) = &mut self.touched {
            touched.extend(made.touched);
        }
        if is_plain && since.is_some_and(|since| since.is_empty()) {
            self.late.append(made.late);
            return;
        }
        for (hash, raw) in made.late.into_all() {
            self.keep(hash, raw);
        }
    }

    /// Lets nodes go to a disk, and come from there.
    pub fn set_disk(&mut self, disk: Disk) {
        self.disk = Some(disk);
        if self.cache.is_empty() {
            self.cache = vec![None; CACHE_SIZE];
        }
    }

    /// Adds a node in its encoded form. Its hash says where it belongs, so it
    /// does no harm if it belongs nowhere.
    pub fn add(&mut self, mut raw: Vec<u8>) -> Hash {
        let hash = keccak256(&raw);
        if plain(&raw).len() < raw.len() {
            // This isn't a node, and nothing in it may count as a place.
            raw.clear();
        }
        self.keep(hash, raw);
        hash
    }

    fn keep(&mut self, hash: Hash, raw: Vec<u8>) {
        match &mut self.own {
            Some(own) => {
                own.insert(hash, raw);
            }
            None => self.insert(hash, raw),
        }
    }

    fn insert(&mut self, hash: Hash, raw: Vec<u8>) {
        if let Some(touched) = &mut self.touched {
            touched.insert(hash);
        }
        let all = match self.late.is_empty() {
            true => Arc::get_mut(&mut self.encoded),
            false => None,
        };
        let is_new = match all {
            Some(all) => all.add(hash, raw),
            None => !self.encoded.contains_key(&hash) && self.late.add(hash, raw),
        };
        if is_new {
            if let Some(added) = &mut self.added {
                added.push(hash);
                if let Some(used) = &mut self.used {
                    used.entry(hash).or_insert(FirstUse::Added);
                }
            }
        }
    }

    /// All nodes in memory, to change them. If another thread has them too, they are copied.
    fn join(&mut self) -> &mut AllNodes {
        let encoded = Arc::make_mut(&mut self.encoded);
        if !self.late.is_empty() {
            let late = std::mem::take(&mut self.late);
            match &self.crew {
                Some(crew) => encoded.extend_together(late, crew),
                None => encoded.extend(late.into_all()),
            }
        }
        encoded
    }

    /// A node in memory, but for those that this thread has added to another one's.
    fn held(&self, hash: &Hash) -> Option<&Vec<u8>> {
        match self.encoded.get(hash) {
            Some(raw) => Some(raw),
            None => self.late.get(hash),
        }
    }

    /// After this, `end_trial` can forget all nodes that come.
    pub fn start_trial(&mut self) {
        self.added = Some(Vec::new());
    }

    /// Forgets the nodes that have come since `start_trial`.
    pub fn end_trial(&mut self) {
        if let Some(added) = self.added.take() {
            for hash in added {
                if self.late.remove(&hash).is_none() {
                    Arc::make_mut(&mut self.encoded).remove(&hash);
                }
            }
        }
    }

    /// Starts to note which nodes are read.
    pub fn start_uses(&mut self) {
        self.used = Some(BTreeMap::new());
    }

    /// Notes that a node is read, if anybody wants to know. One that has only come during the trial
    /// doesn't count. But the state before that can have the same node somewhere else, and whoever
    /// goes over the tries in another order needs it before it comes.
    fn note_use(&mut self, hash: &Hash) {
        let Some(used) = &mut self.used else {
            return;
        };
        let was_there = match used.get(hash) {
            Some(FirstUse::Read) => return,
            Some(FirstUse::Added) => match (&self.disk, &self.view) {
                (Some(disk), _) => disk.has(hash) != Ok(false),
                (None, Some(view)) => !matches!(view.find(hash), Ok(None)),
                (None, None) => false,
            },
            None => true,
        };
        if was_there {
            used.insert(*hash, FirstUse::Read);
        }
    }

    /// The encoded nodes that were read since then, without those that have only come
    /// during the trial under way.
    pub fn take_uses(&mut self) -> Result<Vec<Vec<u8>>, TrieError> {
        let used = self.used.take().unwrap_or_default();
        let mut out = Vec::with_capacity(used.len());
        for (hash, first) in &used {
            if let FirstUse::Read = first {
                out.push(plain(self.raw(hash, Near::default())?).to_vec());
            }
        }
        Ok(out)
    }

    // The disk.

    /// Either code under its full hash, or a trie node under its canonical hash.
    pub fn read(&self, hash: &Hash) -> Result<Vec<u8>, TrieError> {
        let mut raw = self
            .piece(hash, Near::default())?
            .ok_or(TrieError::Missing(*hash))?;
        let full = keccak256(&raw);
        if full == *hash {
            return Ok(raw);
        }
        let node = codec::canonical(&raw);
        if node.len() == raw.len() {
            return Err(TrieError::Disk);
        }
        raw.truncate(node.len());
        let actual = keccak256(&raw);
        access::checked(raw, hash, &actual).ok_or(TrieError::Disk)
    }

    /// Look up code by its disk name. Verify it and report a miss by its code hash.
    pub fn read_code_at(&self, name: &Hash, hash: &Hash) -> Result<Vec<u8>, TrieError> {
        let raw = self
            .piece(name, Near::default())?
            .ok_or(TrieError::Missing(*hash))?;
        let actual = keccak256(&raw);
        access::checked(raw, hash, &actual).ok_or(TrieError::Disk)
    }

    /// Fetch by storage name. Callers authenticate the bytes and report
    /// missing records under the requested content hash.
    fn piece(&self, name: &Hash, near: Near) -> Result<Option<Vec<u8>>, TrieError> {
        let found = match (&self.disk, &self.view) {
            (Some(disk), _) => disk.get_near(name, near.0),
            (None, Some(view)) => view.get_near(name, near.0),
            (None, None) => Ok(None),
        };
        found.map_err(|_| TrieError::Disk)
    }

    /// A node is addressed by its list alone. A match on the full piece
    /// would let code with a position-shaped suffix enter the node cache.
    fn candidate(&self, hash: &Hash, near: Near) -> Result<(Vec<u8>, Hash), TrieError> {
        let raw = self.piece(hash, near)?.ok_or(TrieError::Missing(*hash))?;
        let actual = keccak256(codec::canonical(&raw));
        Ok((raw, actual))
    }

    /// A node in its encoded form, maybe with places after it.
    pub(crate) fn raw(&mut self, hash: &Hash, near: Near) -> Result<&Vec<u8>, TrieError> {
        if let Some(raw) = self.own.as_ref().and_then(|own| own.get(hash)) {
            return Ok(raw);
        }
        if let Some(raw) = self.encoded.get(hash) {
            return Ok(raw);
        }
        if let Some(raw) = self.late.get(hash) {
            return Ok(raw);
        }
        if self.disk.is_none() && self.view.is_none() {
            return Err(TrieError::Missing(*hash));
        }
        if self.cache.is_empty() {
            self.cache = vec![None; SMALL_CACHE_SIZE];
        }
        let place = access::index(hash, self.cache.len()).ok_or(TrieError::Disk)?;
        if !access::hit(&mut self.cache[place], hash, self.moves) {
            let (raw, actual) = self.candidate(hash, near)?;
            if !access::fill(&mut self.cache[place], *hash, self.moves, raw, &actual) {
                return Err(TrieError::Disk);
            }
        }
        match &self.cache[place] {
            Some(cached) => Ok(&cached.raw),
            None => Err(TrieError::Disk),
        }
    }

    /// The same for somebody who reads many of them once. They don't take the place of those
    /// that are read often.
    pub(crate) fn raw_once(&self, hash: &Hash, near: Near) -> Result<Vec<u8>, TrieError> {
        match self.held(hash) {
            Some(raw) => Ok(raw.clone()),
            None => {
                let (raw, actual) = self.candidate(hash, near)?;
                access::checked(raw, hash, &actual).ok_or(TrieError::Disk)
            }
        }
    }

    /// All nodes in memory.
    pub(crate) fn into_encoded(mut self) -> AllNodes {
        self.join();
        Arc::try_unwrap(self.encoded).unwrap_or_else(|encoded| (*encoded).clone())
    }

    /// All nodes that have come since `start_trial`, each after those below it.
    pub(crate) fn into_added(mut self) -> Vec<(Hash, Vec<u8>)> {
        let added = self.added.take().unwrap_or_default();
        let mut all = self.into_encoded();
        let mut out = Vec::with_capacity(added.len());
        for hash in added {
            if let Some(raw) = all.remove(&hash) {
                out.push((hash, raw));
            }
        }
        out
    }

    pub fn has_disk(&self) -> bool {
        self.disk.is_some()
    }

    /// The disk itself.
    pub fn disk(&mut self) -> Option<&mut Disk> {
        self.disk.as_mut()
    }

    /// A view of the disk, for another thread, if there is one.
    pub fn disk_view(&self) -> Option<View> {
        self.disk.as_ref().map(Disk::view)
    }

    /// Whether there is a disk whose files have become much larger than what they are
    /// for.
    pub fn is_large(&self, spare: u64) -> bool {
        self.disk.as_ref().is_some_and(|disk| disk.is_large(spare))
    }

    /// How many bytes the nodes on disk take.
    pub fn disk_bytes(&self) -> u64 {
        self.disk.as_ref().map_or(0, Disk::bytes)
    }

    /// Takes the disk away, to write to it. What is on it can't be found meanwhile.
    pub fn take_disk(&mut self) -> Option<Disk> {
        self.disk.take()
    }

    /// The values of all leaves in memory.
    pub fn values(&self) -> Result<Vec<Vec<u8>>, TrieError> {
        values_in(self.encoded.values().chain(self.late.values()))
    }

    /// The nodes in memory, to get ready for `forget_places`.
    pub fn start_moving(&self) -> Moving {
        Moving {
            encoded: Arc::clone(&self.encoded),
        }
    }

    /// The values of all leaves that have come since then.
    pub fn values_since(&self, moved: &Moved) -> Result<Vec<Vec<u8>>, TrieError> {
        match Arc::ptr_eq(&moved.before, &self.encoded) {
            true => values_in(self.late.values()),
            false => self.values(),
        }
    }

    /// Puts all nodes of a trie that are only in memory on a disk, and those of the tries whose
    /// roots are in its values. Returns which ones these were.
    pub fn write(
        &self,
        disk: &mut Disk,
        root: &Hash,
        root_of: Option<RootOf>,
    ) -> Result<Vec<Hash>, String> {
        let mut written = Vec::new();
        self.write_below(disk, root, 0, root_of, &mut written)?;
        Ok(written)
    }

    /// The same for a node and all below it. Those below others go first, so that the others can
    /// say where they are. Returns where this one is, which is `near` if the node above it has
    /// known that. It hasn't if it was made while this one was only in memory.
    fn write_below(
        &self,
        disk: &mut Disk,
        root: &Hash,
        near: u64,
        root_of: Option<RootOf>,
        written: &mut Vec<Hash>,
    ) -> Result<u64, String> {
        let damaged = |error: TrieError| format!("the state is damaged: {error:?}");
        let raw = match self.held(root) {
            Some(_) if disk.is_fresh(root) => return Ok(disk.recall(root)),
            Some(raw) => raw,
            None if near == 0 => return Ok(disk.recall(root)),
            None => return Ok(near),
        };
        let (hashes, values) = parts_below(raw).map_err(damaged)?;
        let mut places = Vec::with_capacity(hashes.len());
        for (hash, near) in &hashes {
            places.push(self.write_below(disk, hash, *near, root_of, written)?);
        }
        if let Some(root_of) = root_of {
            for (value, near) in &values {
                let root = root_of(value).map_err(damaged)?;
                if root != EMPTY_ROOT {
                    places.push(self.write_below(disk, &root, *near, None, written)?);
                }
            }
        }
        disk.add(root, &with_places(raw, &places))?;
        written.push(*root);
        Ok(disk.recall(root))
    }

    /// Forgets where nodes on disk were, since they are somewhere else now.
    pub fn forget_places(&mut self, moved: &mut Moved) {
        self.roots.0.clear();
        self.moves = self.moves.wrapping_add(1);
        // While somebody else has them too, new nodes go to `late`, and any other change
        // makes a copy of all.
        if Arc::ptr_eq(&moved.before, &self.encoded) {
            std::mem::swap(&mut self.encoded, &mut moved.now);
        } else {
            strip(Arc::make_mut(&mut self.encoded));
        }
        self.late.all_mut().for_each(strip);
    }

    /// Moves the nodes of a trie to others, as far as they are in memory here and not
    /// there yet. Returns the values in those.
    pub fn move_to(&mut self, other: &mut Nodes, root: &Hash) -> Result<Vec<Vec<u8>>, TrieError> {
        let mut values = Vec::new();
        let mut links = vec![link_to(root)];
        while let Some(link) = links.pop() {
            let node = match &link {
                Link::Empty => continue,
                Link::Inline(raw) => decode_node(raw)?,
                Link::Hash(hash, _) => match self.join().remove(hash) {
                    Some(raw) => {
                        let node = decode_held(&raw)?;
                        other.join().add(*hash, raw);
                        node
                    }
                    None if self.disk.is_some() || other.held(hash).is_some() => continue,
                    None => return Err(TrieError::Missing(*hash)),
                },
            };
            match node {
                Node::Leaf(_, value, _) => values.push(value),
                Node::Extension(_, next) => links.push(next),
                Node::Branch(all) => links.extend(all),
            }
        }
        Ok(values)
    }

    /// Forgets all nodes in memory but those, which have come from `move_to`.
    pub fn keep_only(&mut self, kept: Nodes) {
        self.encoded = kept.encoded;
        self.late = kept.late;
    }

    /// Forgets some nodes in memory, which are on the disk by now.
    pub fn forget(&mut self, written: &[Hash]) {
        if !written.is_empty() {
            let encoded = self.join();
            for hash in written {
                encoded.remove(hash);
            }
        }
    }

    /// Begins to find the nodes that tries still need, which `Reach` does without these nodes,
    /// so that others can use them meanwhile. Until `end_forgetting`, this notes each node that
    /// comes, also one that is here already, since a new trie can need it.
    pub fn start_forgetting(&mut self) -> Reach {
        self.touched = Some(HashSet::new());
        Reach {
            encoded: Arc::clone(&self.encoded),
            late: self.late.clone(),
            has_disk: self.disk.is_some() || self.view.is_some(),
            written: HashSet::new(),
            reached: AllNodes::new(),
        }
    }

    /// Whether something is between `start_forgetting` and `end_forgetting`.
    pub fn is_forgetting(&self) -> bool {
        self.touched.is_some()
    }

    /// Forgets the nodes that `Reach` hasn't found, if none has come again since. With none,
    /// it only ends what `start_forgetting` has begun.
    pub fn end_forgetting(&mut self, reached: Option<&mut Reached>) {
        let touched = self.touched.take().unwrap_or_default();
        let reached = match reached {
            Some(reached) => reached,
            None => return,
        };
        let mut again = Vec::new();
        for hash in touched {
            if let Some(raw) = reached
                .encoded
                .get(&hash)
                .or_else(|| reached.late.get(&hash))
            {
                if !reached.now.contains_key(&hash) && !reached.written.contains(&hash) {
                    again.push((hash, raw.clone()));
                }
            }
        }
        // Nobody else has these yet.
        Arc::make_mut(&mut reached.now).extend(again);
        if Arc::ptr_eq(&reached.encoded, &self.encoded) {
            // What has come meanwhile is in `late`, with those that were there before.
            self.late.leave_out(&reached.late);
            std::mem::swap(&mut self.encoded, &mut reached.now);
            return;
        }
        // Somebody has made a copy of them all to change it.
        let encoded = self.join();
        for hash in reached
            .encoded
            .iter()
            .chain(reached.late.iter())
            .map(|(hash, _)| hash)
        {
            if !reached.now.contains_key(hash) {
                encoded.remove(hash);
            }
        }
    }

    /// How many nodes aren't on disk.
    pub fn len(&self) -> usize {
        self.encoded.len() + self.late.len()
    }

    pub fn is_empty(&self) -> bool {
        self.encoded.is_empty() && self.late.is_empty()
    }

    /// The value at a key, if there is one.
    pub fn get(&mut self, root: &Hash, key: &[u8]) -> Result<Option<Vec<u8>>, TrieError> {
        match self.find(root, key)? {
            Some((value, _)) => Ok(Some(value)),
            None => Ok(None),
        }
    }

    /// The same for a value that has the root of another trie. It remembers where that is.
    pub fn get_with_root(
        &mut self,
        root: &Hash,
        key: &[u8],
        root_of: RootOf,
    ) -> Result<Option<Vec<u8>>, TrieError> {
        let Some((value, near)) = self.find(root, key)? else {
            return Ok(None);
        };
        if near.0 != 0 {
            self.roots.insert(root_of(&value)?, near);
        }
        Ok(Some(value))
    }

    /// What this knows of where a root is, for other threads.
    pub fn place_of_root(&self, root: &Hash) -> Roots {
        let mut found = Roots::default();
        if let Some(near) = self.roots.0.get(root) {
            found.insert(*root, *near);
        }
        found
    }

    /// Learns where roots are from another thread, which has the same disk.
    pub fn add_roots(&mut self, roots: Roots) {
        self.roots.add(roots);
    }

    /// The link to a root, with its place if some value has said that.
    fn top(&self, root: &Hash) -> Link {
        match self.roots.0.get(root) {
            Some(near) => Link::Hash(*root, *near),
            None => link_to(root),
        }
    }

    /// The value at a key, and the place that its leaf has.
    fn find(&mut self, root: &Hash, key: &[u8]) -> Result<Option<(Vec<u8>, Near)>, TrieError> {
        self.walk_key(root, key, None)
    }

    /// The encoded nodes on the way to a key, from the root on. They prove what
    /// is there, or that nothing is.
    pub fn proof(&mut self, root: &Hash, key: &[u8]) -> Result<Vec<Vec<u8>>, TrieError> {
        let mut out = Vec::new();
        self.walk_key(root, key, Some(&mut out))?;
        Ok(out)
    }

    fn walk_key(
        &mut self,
        root: &Hash,
        key: &[u8],
        mut proof: Option<&mut Vec<Vec<u8>>>,
    ) -> Result<Option<(Vec<u8>, Near)>, TrieError> {
        let path = nibbles(key);
        let mut at = 0;
        let mut link = self.top(root);
        let mut require_branch = false;
        loop {
            if let (Some(out), Link::Hash(hash, near)) = (&mut proof, &link) {
                out.push(plain(self.raw(hash, *near)?).to_vec());
            }
            let node = self.checked(&link, at, path.len())?;
            if require_branch && !matches!(node, Some(Node::Branch(_))) {
                return Err(TrieError::Node);
            }
            match wire::route(node, &path[at..]) {
                Step::Bad => return Err(TrieError::Node),
                Step::Miss => return Ok(None),
                Step::Found(value, near) => return Ok(Some((value, near))),
                Step::Descend(next, count, check) => {
                    at += count;
                    link = next;
                    require_branch = check;
                }
            }
        }
    }

    /// Puts each value at its key or removes it for an empty value.
    /// All keys must have the same width. The last write to each key wins.
    pub fn update(&mut self, root: &Hash, changes: Changes) -> Result<Hash, TrieError> {
        let link = self.change(&self.top(root), &sorted(changes, None)?, 0)?;
        Ok(self.root_of(link))
    }

    fn root_of(&mut self, link: Link) -> Hash {
        match link {
            Link::Empty => EMPTY_ROOT,
            Link::Hash(hash, _) => hash,
            Link::Inline(raw) => self.add(raw),
        }
    }

    /// The first node of a trie whose keys have `size` bytes, so that several threads can each
    /// change some of what is below it.
    pub fn open(&mut self, root: &Hash, size: usize) -> Result<Opened, TrieError> {
        let link = self.top(root);
        let links = match self.checked(&link, 0, 2 * size)? {
            Some(Node::Branch(links)) => Some(links),
            _ => None,
        };
        Ok(Opened { link, links, size })
    }

    /// Does what `update` does for those changes whose keys begin with a nibble. The trie has
    /// to have parts.
    pub fn change_part(
        &mut self,
        opened: &Opened,
        nibble: usize,
        changes: Changes,
    ) -> Result<Part, TrieError> {
        let Some(links) = &opened.links else {
            return Err(TrieError::Node);
        };
        let child = links.get(nibble).ok_or(TrieError::Node)?;
        let entries = sorted(changes, Some((opened.size, nibble)))?;
        let link = self.change(child, &entries, 1)?;
        Ok(Part { nibble, link })
    }

    /// Puts changed parts of a trie together, and returns its new root. The nodes of those
    /// parts have to be here if only one part of the trie is left.
    pub fn close(&mut self, opened: &Opened, parts: Vec<Part>) -> Result<Hash, TrieError> {
        let mut links = opened.links.clone().ok_or(TrieError::Node)?;
        let mut changed = 0;
        for Part { nibble, link } in parts {
            if change::install(&mut links[nibble], link) {
                changed |= 1 << nibble;
            }
        }
        let link = self.finish_branch(Some(&opened.link), links, changed, 0, 2 * opened.size)?;
        Ok(self.root_of(link))
    }

    /// Takes what this thread has added to the nodes of another one so far.
    pub fn take_own(&mut self) -> NodeMap {
        self.own.replace(NodeMap::default()).unwrap_or_default()
    }

    /// Does the same as `update` for many tries, with several threads if there is enough to do.
    /// Returns their new roots in this order.
    pub fn update_all(&mut self, tries: Vec<(Hash, Changes)>) -> Result<Vec<Hash>, TrieError> {
        let mut count = 0;
        for (_, changes) in &tries {
            count += changes.len();
        }
        let most = std::cmp::min(processors(), MOST_THREADS);
        let threads = std::cmp::min(count / CHANGES_PER_THREAD, most);
        // Whoever wants to know which nodes are read needs all of them here, and the nodes of
        // another thread can't be shared once more.
        if threads < 2 || self.used.is_some() || self.own.is_some() {
            let mut roots = Vec::with_capacity(tries.len());
            for (root, changes) in tries {
                roots.push(self.update(&root, changes)?);
            }
            return Ok(roots);
        }

        let plan = self.plan(tries)?;
        let shared = self.share().map_err(|_| TrieError::Disk)?;
        let work = Arc::new(ChangeWork { shared, plan });
        let plan = &work.plan;
        let results = match &self.crew {
            Some(crew) => crew.share_out(Arc::clone(&work), plan.parts.len(), threads),
            None => {
                let change = |own: &mut Nodes, index: usize| plan.change(own, index);
                share_out(plan.parts.len(), threads, || work.shared.share_on(), change)
            }
        };
        let mut roots = Vec::with_capacity(plan.tries.len());
        for root in self.close_all(plan, results.into_iter().map(Some)) {
            roots.push(root?.ok_or(TrieError::Node)?);
        }
        Ok(roots)
    }

    /// Cuts the work for many tries into parts. A large one has up to 16.
    fn plan(&mut self, tries: Vec<(Hash, Changes)>) -> Result<ChangePlan, TrieError> {
        let mut plan = ChangePlan::default();
        for (trie, (root, changes)) in tries.into_iter().enumerate() {
            let link = self.top(&root);
            let entries = sorted(changes, None)?;
            let mut links = None;
            if entries.len() >= CHANGES_PER_THREAD {
                if let Some(Node::Branch(found)) = self.checked(&link, 0, entries[0].path.len())? {
                    links = Some(found);
                }
            }
            let mut at = 0;
            while links.is_some() && at < entries.len() {
                let (start, nibble) = (at, entries[at].path[0]);
                at += codec::span(&entries[start..], 0, nibble);
                plan.parts.push(ToChange {
                    trie,
                    nibble: nibble as usize,
                    range: start..at,
                });
            }
            if links.is_none() {
                plan.parts.push(ToChange {
                    trie,
                    nibble: 0,
                    range: 0..entries.len(),
                });
            }
            plan.tries.push(Changing {
                link,
                links,
                entries,
            });
        }
        Ok(plan)
    }

    /// Does all parts with some threads, each with nodes like `shared`. Those that this hasn't
    /// come to before `is_over` have no result.
    fn change_parts(
        shared: &Nodes,
        plan: &ChangePlan,
        threads: usize,
        is_over: &IsOver<'_>,
    ) -> Vec<Option<Changed>> {
        let change = |own: &mut Nodes, index: usize| match is_over() {
            true => None,
            false => Some(plan.change(own, index)),
        };
        share_out(plan.parts.len(), threads, || shared.share_on(), change)
    }

    /// Puts the parts of all tries together, and returns their roots. A trie of which a part has
    /// no result has none.
    fn close_all(
        &mut self,
        plan: &ChangePlan,
        results: impl IntoIterator<Item = Option<Changed>>,
    ) -> Vec<Result<Option<Hash>, TrieError>> {
        let mut results = plan.parts.iter().zip(results).peekable();
        let mut tries = Vec::with_capacity(plan.tries.len());
        let mut made = Vec::with_capacity(plan.parts.len());
        for index in 0..plan.tries.len() {
            let mut parts = Ok(Some(Vec::new()));
            while let Some((part, result)) = results.next_if(|(part, _)| part.trie == index) {
                match (result, &mut parts) {
                    (Some(Ok((link, nodes))), Ok(Some(parts))) => {
                        parts.push((part, link));
                        made.push(nodes);
                    }
                    (Some(Err(problem)), Ok(_)) => parts = Err(problem),
                    (None, Ok(_)) => parts = Ok(None),
                    _ => {}
                }
            }
            tries.push(parts);
        }
        self.add_all(made);
        let mut roots = Vec::with_capacity(tries.len());
        for (trie, parts) in plan.tries.iter().zip(tries) {
            roots.push(match parts {
                Ok(Some(parts)) => self.close_parts(trie, parts).map(Some),
                Ok(None) => Ok(None),
                Err(problem) => Err(problem),
            });
        }
        roots
    }

    /// Puts the parts of a trie together, and returns its root.
    fn close_parts(
        &mut self,
        trie: &Changing,
        parts: Vec<(&ToChange, Link)>,
    ) -> Result<Hash, TrieError> {
        let mut whole = trie.link.clone();
        let mut links = trie.links.clone();
        let mut changed = 0;
        for (part, new) in parts {
            match &mut links {
                Some(links) => {
                    if change::install(&mut links[part.nibble], new) {
                        changed |= 1 << part.nibble;
                    }
                }
                None => whole = new,
            }
        }
        if let Some(links) = links {
            let length = trie.entries[0].path.len();
            whole = self.finish_branch(Some(&trie.link), links, changed, 0, length)?;
        }
        Ok(self.root_of(whole))
    }

    /// The nonempty part requested by build.
    fn build_node(&mut self, entries: &[Entry], depth: usize) -> Node {
        let first = &entries[0].path;
        if entries.len() == 1 {
            return Node::Leaf(
                first[depth..].to_vec(),
                entries[0].value.clone(),
                Near::default(),
            );
        }
        // They are sorted, so all of them share what the first and last do.
        let last = &entries[entries.len() - 1].path;
        let agreed = shared(&first[depth..], &last[depth..]);
        if agreed > 0 {
            let below = self.build(entries, depth + agreed);
            let path = first[depth..depth + agreed].to_vec();
            return Node::Extension(path, below);
        }
        let mut links = Vec::with_capacity(16);
        let mut at = 0;
        let mut nibble = 0;
        while nibble < 16 {
            let start = at;
            at += codec::span(&entries[start..], depth, nibble);
            links.push(self.build(&entries[start..at], depth + 1));
            nibble += 1;
        }
        Node::Branch(links)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::whole::Trie;
    use crate::{codec::put_link, compact, listed};

    #[test]
    fn splitting_an_extension_seeds_only_the_original_digit() {
        let mut nodes = Nodes::new();
        let original = Link::Hash([7; 32], Near(42));
        for digit in 0..16u8 {
            for tail in [vec![], vec![0], vec![5, 0, 15], vec![9; 61]] {
                let slots = nodes.seed(digit, &tail, original.clone()).unwrap();
                assert_eq!(slots.len(), 16);
                for (i, link) in slots.iter().enumerate() {
                    if i != digit as usize {
                        assert_eq!(link, &Link::Empty);
                    } else if tail.is_empty() {
                        assert!(matches!(link, Link::Hash(_, Near(42))));
                        assert_eq!(link, &original);
                    } else {
                        let Some(Node::Extension(got, next)) = nodes.node(link).unwrap() else {
                            panic!("expected the original suffix");
                        };
                        assert_eq!(got, tail);
                        assert_eq!(next, original);
                        assert!(matches!(next, Link::Hash(_, Near(42))));
                    }
                }
            }
        }
        assert_eq!(nodes.seed(16, &[0], original), Err(TrieError::Node));
    }

    #[test]
    fn collapse_requires_the_untouched_siblings_record() {
        let mut nodes = Nodes::new();
        let left = (vec![0x1f], vec![1; 40]);
        let right = (vec![0xef], vec![2; 40]);
        let root = nodes
            .update(&EMPTY_ROOT, vec![left.clone(), right.clone()])
            .unwrap();
        let drop_right = vec![(right.0.clone(), Vec::new())];
        let mut replay = Nodes::new();
        for bytes in nodes.proof(&root, &right.0).unwrap() {
            replay.add(bytes);
        }
        let old_left = nodes.proof(&root, &left.0).unwrap().pop().unwrap();
        assert_eq!(
            replay.update(&root, drop_right.clone()),
            Err(TrieError::Missing(keccak256(&old_left)))
        );
        replay.add(old_left.clone());
        replay.start_uses();
        let after = replay.update(&root, drop_right.clone()).unwrap();
        let witness = replay.take_uses().unwrap();
        assert_eq!(
            witness.iter().filter(|bytes| **bytes == old_left).count(),
            1
        );
        let mut independent = Nodes::new();
        for bytes in witness {
            independent.add(bytes);
        }
        assert_eq!(independent.update(&root, drop_right), Ok(after));
        let mut fresh = Trie::new();
        fresh.insert(&left.0, left.1);
        assert_eq!(after, fresh.root());
        assert_eq!(replay.get(&root, &right.0), Ok(Some(right.1)));
    }

    #[test]
    fn collapse_checks_the_remaining_key_width() {
        let mut nodes = Nodes::new();
        let mut links = vec![Link::Empty; 16];
        links[4] = nodes.store(&Node::Leaf(vec![0, 1], vec![1; 40], Near(0)));
        links[9] = nodes.store(&Node::Leaf(vec![0], vec![2; 40], Near(0)));
        let parent = nodes.store(&Node::Branch(links));
        let root = nodes.root_of(parent);
        assert_eq!(
            nodes.update(&root, vec![(vec![0x90], vec![])]),
            Err(TrieError::Node)
        );
        assert_eq!(nodes.get(&root, &[0x90]), Ok(Some(vec![2; 40])));
    }

    /// Compare the *actual* mutable sweep to independent rebuilds of each
    /// subtree. Equal replies keep their place, even on an explicit rewrite.
    #[test]
    fn writes_back_only_changed_children() {
        let mut nodes = Nodes::new();
        let entries = (0..16u8)
            .map(|d| (vec![d << 4, 7], vec![d + 1; 40]))
            .collect();
        let root = nodes.update(&EMPTY_ROOT, entries).unwrap();
        let Some(Node::Branch(mut links)) = nodes.node(&link_to(&root)).unwrap() else {
            panic!("expected a full branch");
        };
        for (i, child) in links.iter_mut().enumerate() {
            let Link::Hash(_, near) = child else {
                panic!("expected a hashed child");
            };
            near.0 = 100 + i as u64;
        }
        let before = links.clone();
        let mut edits = Vec::new();
        let mut expected = 0;
        for d in (0..16u8).rev() {
            let key = vec![d << 4, 7];
            match d % 4 {
                0 => continue,
                1 => edits.push((key, vec![d + 1; 40])),
                2 => {
                    edits.push((key, Vec::new()));
                    expected |= 1 << d;
                }
                _ => {
                    edits.push((key.clone(), Vec::new()));
                    edits.push((key, vec![42; 40]));
                    edits.push((vec![d << 4, 8], vec![3]));
                    expected |= 1 << d;
                }
            }
        }
        let ordered = sorted(edits.clone(), None).unwrap();
        let mask = nodes.change_children(&mut links, &ordered, 0).unwrap();
        assert_eq!(mask, expected);
        for d in 0..16 {
            let chunk: Vec<Entry> = ordered
                .iter()
                .filter(|e| e.path[0] as usize == d)
                .cloned()
                .collect();
            assert_eq!(nodes.change(&before[d], &chunk, 1).unwrap(), links[d]);
            if mask & (1 << d) == 0 {
                let Link::Hash(_, near) = &links[d] else {
                    panic!("lost a child")
                };
                assert_eq!(near.0, 100 + d as u64);
            }
        }
        let new_link = nodes
            .finish_branch(Some(&link_to(&root)), links, mask, 0, 4)
            .unwrap();
        let new_root = nodes.root_of(new_link);
        assert_eq!(nodes.update(&root, edits), Ok(new_root));
        for d in 0..16u8 {
            assert_eq!(nodes.get(&root, &[d << 4, 7]), Ok(Some(vec![d + 1; 40])));
        }
    }

    #[test]
    fn leaf_edits_preserve_the_correct_sorted_entries() {
        for old in 0..5u8 {
            for mut pattern in 0..243u32 {
                let mut batch = Vec::new();
                let mut expected = BTreeMap::new();
                expected.insert(vec![old], vec![8]);
                for key in 0..5u8 {
                    let action = pattern % 3;
                    pattern /= 3;
                    if action == 0 {
                        continue;
                    }
                    let value = if action == 1 {
                        expected.remove(&vec![key]);
                        Vec::new()
                    } else {
                        expected.insert(vec![key], vec![key + 1]);
                        vec![key + 1]
                    };
                    batch.push(Entry {
                        path: vec![key],
                        value,
                    });
                }
                let original = Entry {
                    path: vec![old],
                    value: vec![8],
                };
                let actual = change::leaves(Some(original), &batch);
                let actual: Vec<_> = actual.into_iter().map(|e| (e.path, e.value)).collect();
                assert_eq!(actual, expected.into_iter().collect::<Vec<_>>());
            }
        }
    }

    // The zero key has a sibling at every nibble. A single edit
    // therefore returns through all 64 mutable branch frames.
    #[test]
    fn change_all_the_way_back_to_the_root() {
        let zero = vec![0; 32];
        let mut siblings = Vec::new();
        for depth in 0..64 {
            let mut key = zero.clone();
            key[depth / 2] = if depth % 2 == 0 { 0x10 } else { 1 };
            let value = vec![depth as u8 + 1];
            siblings.push((key, value));
        }
        let rebuild = |siblings: &Changes| {
            let mut trie = Trie::new();
            for (key, value) in siblings {
                trie.insert(key, value.clone());
            }
            trie
        };
        let mut nodes = Nodes::new();
        let first = nodes.update(&EMPTY_ROOT, siblings.clone()).unwrap();
        assert_eq!(first, rebuild(&siblings).root());
        let mut root = first;
        for size in [1, 32, 33, 1] {
            let value = vec![7; size];
            let mut expected = rebuild(&siblings);
            expected.insert(&zero, value.clone());
            root = nodes.update(&root, vec![(zero.clone(), value)]).unwrap();
            assert_eq!(root, expected.root());
        }
        assert_eq!(
            nodes.update(&root, vec![(zero.clone(), Vec::new())]),
            Ok(first)
        );
        let deletes = siblings.into_iter().map(|(k, _)| (k, Vec::new())).collect();
        let mut last = Trie::new();
        last.insert(&zero, vec![7]);
        assert_eq!(nodes.update(&root, deletes), Ok(last.root()));
        assert_eq!(nodes.get(&root, &zero), Ok(Some(vec![7])));
        assert_eq!(nodes.get(&first, &zero), Ok(None));
    }

    #[test]
    fn a_failed_child_keeps_the_old_root_readable() {
        let mut nodes = Nodes::new();
        let left = (vec![0x12], vec![8; 40]);
        let right = (vec![0xa2], vec![9; 40]);
        let root = nodes
            .update(&EMPTY_ROOT, vec![left.clone(), right.clone()])
            .unwrap();
        // Supply just the old root and the left side. The first write
        // completes before the missing right child stops the batch.
        let mut partial = Nodes::new();
        for bytes in nodes.proof(&root, &left.0).unwrap() {
            partial.add(bytes);
        }
        let edits = vec![(left.0.clone(), vec![3; 40]), (right.0.clone(), Vec::new())];
        let before = partial.len();
        assert!(matches!(
            partial.update(&root, edits.clone()),
            Err(TrieError::Missing(_))
        ));
        assert!(partial.len() > before);
        assert_eq!(partial.get(&root, &left.0), Ok(Some(left.1)));
        for bytes in nodes.proof(&root, &right.0).unwrap() {
            partial.add(bytes);
        }
        let expected = nodes.update(&root, edits.clone()).unwrap();
        assert_eq!(partial.update(&root, edits), Ok(expected));
        assert_eq!(partial.get(&root, &right.0), Ok(Some(right.1)));
    }

    #[test]
    fn node_wire_round_trips_and_excludes_disk_hints() {
        let mut refs = vec![Link::Empty; 16];
        refs[0] = Link::Inline(leaf(&[1], 1));
        refs[8] = Link::Hash([9; 32], Near(77));
        refs[15] = Link::Hash([3; 32], Near(0));
        for node in [
            Node::Leaf(vec![], vec![0x7f], Near(91)),
            Node::Leaf(vec![1, 2, 3], vec![0x80; 256], Near(91)),
            Node::Extension(vec![0], Link::Hash([1; 32], Near(55))),
            Node::Branch(refs),
        ] {
            let raw = encode_node(&node);
            let decoded = decode_node(&raw).unwrap();
            assert_eq!(encode_node(&decoded), raw);
            for end in 0..raw.len() {
                assert!(decode_node(&raw[..end]).is_err());
            }
            let mut stored = raw.clone();
            put_known(&mut stored, &node);
            assert!(raw.len() < stored.len());
            assert!(decode_node(&stored).is_err());
            let (held, size) = decode_with_size(&stored).unwrap();
            assert_eq!(size, raw.len());
            assert_eq!(encode_node(&held), raw);
            let mut restored = raw;
            put_known(&mut restored, &held);
            assert_eq!(restored, stored);
            stored.pop();
            assert!(decode_held(&stored).is_err());
        }
    }

    #[test]
    fn rejects_bad_child_references_and_list_arities() {
        for count in [0, 1, 3, 16, 18, 65536] {
            assert!(decode_node(&listed(&vec![0x80; count])).is_err());
        }
        let mut branch = vec![0x80; 17];
        branch[16] = 0;
        assert!(decode_node(&listed(&branch)).is_err());
        // A child of 32 bytes must be hashed. The last field is always empty.
        for size in [31, 32, 33] {
            let mut row = leaf(&[], size - 3);
            assert_eq!(row.len(), size);
            row.extend_from_slice(&[0x80; 16]);
            assert_eq!(decode_node(&listed(&row)).is_ok(), size < 32);
        }
        for bad in [
            vec![0xc2, 0x00, 0x80],       // empty extension
            vec![0xc2, 0x11, 0x80],       // empty child
            vec![0xc2, 0x20, 0xc0],       // a list as a leaf value
            vec![0xc2, 0xc0, 0x01],       // a list as a path
            vec![0xc3, 0x20, 0x81, 0x01], // non-minimal string
            vec![0xf8, 2, 0x20, 1],       // non-minimal list
        ] {
            assert!(decode_node(&bad).is_err());
        }
    }

    #[test]
    fn cache_rechecks_only_the_key_and_forgets_stale_hints() {
        let dir = std::env::temp_dir().join(format!("trie-cache-{}", std::process::id()));
        let (mut disk, _) = Disk::open(dir.to_str().unwrap()).unwrap();
        let first = leaf(&[1, 2], 40);
        let second = leaf(&[2, 3], 41);
        let a = keccak256(&first);
        let b = keccak256(&second);
        let mut wrong = a;
        wrong[31] ^= 1;
        let stored = with_places(&first, &[123]);
        let here = disk.add(&a, &stored).unwrap();
        let there = disk.add(&b, &second).unwrap();
        disk.add(&wrong, &stored).unwrap();
        disk.commit(b"cache").unwrap();

        // Force replacements deterministically, without depending on
        // finding any two particular digests.
        let mut nodes = Nodes::seen(disk.view());
        nodes.cache = vec![None];
        assert_eq!(access::index(&a, 0), None);
        assert_eq!(
            access::index(&a, CACHE_SIZE),
            access::index(&wrong, CACHE_SIZE)
        );
        assert_eq!(nodes.raw(&a, Near(there)), Ok(&stored));
        assert_eq!(nodes.raw(&wrong, Near(here)), Err(TrieError::Disk));
        let absent = [99; 32];
        assert_eq!(
            nodes.raw(&absent, Near(here)),
            Err(TrieError::Missing(absent))
        );
        assert_eq!(nodes.raw_once(&b, Near(here + 1)), Ok(second.clone()));
        assert_eq!(nodes.cache[0].as_ref().unwrap().hash, a);
        assert_eq!(nodes.raw(&a, Near(0)), Ok(&stored));

        let mut moved = nodes.start_moving().run().unwrap();
        nodes.forget_places(&mut moved);
        assert_eq!(nodes.raw(&a, Near(here)), Ok(&first));
        assert_eq!(nodes.cache[0].as_ref().unwrap().moves, nodes.moves);
        assert_eq!(nodes.raw(&b, Near(here)), Ok(&second));
        assert_eq!(nodes.cache[0].as_ref().unwrap().hash, b);
        assert_eq!(nodes.raw(&a, Near(here)), Ok(&stored));
        assert_eq!(nodes.proof(&a, &[0x12]), Ok(vec![first]));
        drop((nodes, disk));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn prefixing_a_leaf_keeps_the_storage_hint() {
        let child = Node::Leaf(vec![3, 4], vec![7; 40], Near(54321));
        let fused = rewrite::prepend(&[1, 2], Some(child), &Link::Empty);
        let Some(Node::Leaf(path, value, place)) = fused else {
            panic!("expected a leaf");
        };
        assert_eq!(path, vec![1, 2, 3, 4]);
        assert_eq!(value, vec![7; 40]);
        // Near's equality ignores the place, so compare the word itself.
        assert_eq!(place.0, 54321);
        assert_eq!(rewrite::split(&[1, 16], 1), None);
        assert_eq!(rewrite::split(&[1, 2], 2), None);
        assert_eq!(rewrite::split(&[], usize::MAX), None);
        let ext = Node::Extension(vec![1], Link::Empty);
        assert!(!rewrite::fits(&ext, usize::MAX, usize::MAX));
        assert!(!rewrite::fits(&ext, 63, 64));
        assert!(rewrite::fits(&ext, 62, 64));
    }

    #[test]
    fn disk_identity_of_a_node_excludes_its_hints() {
        let dir = std::env::temp_dir().join(format!("trie-name-{}", std::process::id()));
        let (mut disk, _) = Disk::open(dir.to_str().unwrap()).unwrap();
        let raw = leaf(&[1, 2], 40);
        let stored = with_places(&raw, &[37]);
        let key = keccak256(&raw);
        let code = keccak256(&stored);
        disk.add(&key, &stored).unwrap();
        disk.add(&code, &stored).unwrap();
        disk.commit(b"both").unwrap();
        let mut nodes = Nodes::on(disk);
        assert_eq!(nodes.get(&key, &[0x12]), Ok(Some(vec![7; 40])));
        assert_eq!(nodes.read(&key), Ok(raw));
        assert_eq!(nodes.read(&code), Ok(stored.clone()));
        // Code under its own digest cannot authenticate a different node.
        assert_eq!(nodes.get(&code, &[0x12]), Err(TrieError::Disk));
        assert_eq!(nodes.raw_once(&code, Near::default()), Err(TrieError::Disk));
        assert_eq!(nodes.read(&code), Ok(stored));
        drop(nodes);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn list_prefix_matches_the_rlp_reader() {
        for tag in 0..=255u8 {
            for digit in [0, 1, 55, 56, 255] {
                let mut raw = vec![tag, digit, 0, 1];
                raw.resize(264, 0);
                for size in [0, 1, 2, 3, 4, 56, 57, 58, 257, 264] {
                    let bytes = &raw[..size];
                    assert_eq!(plain(bytes), Reader::new(bytes).raw().unwrap_or(bytes));
                }
            }
        }
        for size in [0, 30, 31, 32, 55, 56, 255, 256, 65535, 65536] {
            let node = listed(&vec![0x80; size]);
            let stored = with_places(&node, &[0, u64::MAX]);
            assert_eq!(
                &stored[node.len()..],
                &[0u64.to_le_bytes(), u64::MAX.to_le_bytes()].concat()
            );
            assert_eq!(plain(&stored), node);
            assert_eq!(with_places(&stored, &[0, 0]), node);
            assert_eq!(with_places(&stored, &[42]), with_places(&node, &[42]));
            assert_eq!(without_places(&keccak256(&node), stored.clone()), node);
            // The same bytes under their own hash could be contract code.
            assert_eq!(without_places(&keccak256(&stored), stored.clone()), stored);
        }
    }

    #[test]
    fn moving_children_keeps_proofs_and_witnesses() {
        let dir = std::env::temp_dir().join(format!("trie-positions-{}", std::process::id()));
        let folder = dir.to_str().unwrap();
        let mut memory = Nodes::new();
        let key = [0x12; 32];
        let changes = vec![(key.to_vec(), vec![3; 50]), (vec![0x45; 32], vec![4; 50])];
        let root = memory.update(&EMPTY_ROOT, changes).unwrap();
        let proof = memory.proof(&root, &key).unwrap();
        let (mut disk, _) = Disk::open(folder).unwrap();
        memory.write(&mut disk, &root, None).unwrap();
        disk.commit(b"first").unwrap();
        let parent = disk.get(&root).unwrap().unwrap();
        let (children, _) = parts_below(&parent).unwrap();
        assert_eq!(children.len(), 2);
        let mut moved = Vec::new();
        for (hash, place) in children {
            let raw = disk.get(&hash).unwrap().unwrap();
            let new = disk.add_again(&hash, &raw).unwrap();
            assert_ne!(new, place);
            moved.push(new);
        }
        let next = with_places(&parent, &moved);
        assert_ne!(parent, next);
        assert_eq!(plain(&next), proof[0]);
        let copy = disk.add_again(&root, &next).unwrap();
        disk.commit(b"second").unwrap();
        drop(disk);

        let (disk, _) = Disk::open(folder).unwrap();
        assert_eq!(disk.get(&root).unwrap(), Some(parent));
        assert_eq!(disk.get_near(&root, copy).unwrap(), Some(next));
        let mut reopened = Nodes::on(disk);
        reopened.roots.insert(root, Near(copy));
        reopened.start_uses();
        assert_eq!(reopened.get(&root, &key), Ok(Some(vec![3; 50])));
        let witness = reopened.take_uses().unwrap();
        assert_eq!(reopened.proof(&root, &key).unwrap(), proof);
        assert_eq!(witness.len(), proof.len());
        let mut replay = Nodes::new();
        for raw in witness {
            assert!(proof.contains(&raw));
            replay.add(raw);
        }
        assert_eq!(replay.proof(&root, &key).unwrap(), proof);
        drop(reopened);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn compact_paths_keep_the_flag_and_every_nibble() {
        assert_eq!(nibbles(&[0x01, 0xab, 0xf0]), vec![0, 1, 10, 11, 15, 0]);
        assert_eq!(compact(&[], true), vec![0x20]);
        assert_eq!(compact(&[1, 2, 3], false), vec![0x11, 0x23]);
        assert_eq!(compact(&[1, 2, 3, 4], true), vec![0x20, 0x12, 0x34]);
        let mut path = Vec::new();
        for i in 0..=64 {
            for leaf in [true, false] {
                let encoded = compact(&path, leaf);
                assert_eq!(codec::decode(&encoded), Some((leaf, path.clone())));
            }
            path.push((i % 16) as u8);
        }
        assert_eq!(codec::decode(&[]), None);
        for byte in 0..=255u8 {
            let valid = byte < 64 && (byte & 0x10 != 0 || byte & 15 == 0);
            assert_eq!(codec::decode(&[byte]).is_some(), valid);
        }
    }

    #[test]
    fn child_references_change_at_32_bytes() {
        let mut nodes = Nodes::new();
        for size in [31, 32, 33] {
            let leaf = Node::Leaf(vec![], vec![1; size - 3], Near::default());
            let encoded = encode_node(&leaf);
            assert_eq!(encoded.len(), size);
            let mut expected = Vec::new();
            if size < 32 {
                expected.extend_from_slice(&encoded);
            } else {
                expected.push(0xa0);
                expected.extend_from_slice(&keccak256(&encoded));
            }
            let mut full = Vec::new();
            crate::put_child(&mut full, &encoded);
            assert_eq!(full, expected);
            let link = nodes.store(&leaf);
            assert_eq!(wire::link(&expected), Some(link.clone()));
            let mut incremental = Vec::new();
            put_link(&mut incremental, &link);
            assert_eq!(incremental, expected);
        }
    }

    #[test]
    fn even_a_short_root_is_hashed() {
        let mut nodes = Nodes::new();
        assert_eq!(Trie::new().root(), EMPTY_ROOT);
        assert_eq!(nodes.update(&EMPTY_ROOT, vec![]), Ok(EMPTY_ROOT));
        // Keccak of the RLP c4 82 20 12 01, a leaf with key 0x12 and value 1.
        let expected = [
            0x2d, 0xe3, 0x32, 0x53, 0x8c, 0x25, 0x59, 0x46, 0xed, 0x20, 0x04, 0xd4, 0xff, 0xd7,
            0x07, 0xd8, 0x95, 0x2b, 0xfe, 0x28, 0xbd, 0x6a, 0x3e, 0x5d, 0xc5, 0x68, 0x0b, 0x63,
            0xa4, 0x98, 0xf6, 0x2c,
        ];
        let mut full = Trie::new();
        full.insert(&[0x12], vec![1]);
        assert_eq!(full.root(), expected);
        let incremental = nodes.update(&EMPTY_ROOT, vec![(vec![0x12], vec![1])]);
        assert_eq!(incremental, Ok(expected));
    }

    #[test]
    fn state_keys_and_last_writes_match_a_fresh_root() {
        let a = vec![0; 32];
        let mut b = a.clone();
        b[31] = 1;
        let mut c = a.clone();
        c[0] = 0xf0;
        let mut nodes = Nodes::new();
        let before = nodes
            .update(
                &EMPTY_ROOT,
                vec![(a.clone(), vec![7]), (b.clone(), vec![9])],
            )
            .unwrap();
        let after = nodes
            .update(
                &before,
                vec![
                    (a.clone(), vec![8]),
                    (a.clone(), vec![]),
                    (b.clone(), vec![10]),
                    (c.clone(), vec![11]),
                    (c.clone(), vec![]),
                    (c.clone(), vec![12]),
                ],
            )
            .unwrap();
        let mut reference = Trie::new();
        reference.insert(&c, vec![12]);
        reference.insert(&b, vec![10]);
        assert_eq!(after, reference.root());
        assert_eq!(nodes.get(&after, &a), Ok(None));
        assert_eq!(nodes.get(&before, &a), Ok(Some(vec![7])));
    }

    #[test]
    fn rejects_a_change_for_a_different_part() {
        let mut nodes = Nodes::new();
        let left = vec![0; 32];
        let mut right = left.clone();
        right[0] = 0x10;
        let entries = vec![(left.clone(), vec![1]), (right.clone(), vec![2])];
        let root = nodes.update(&EMPTY_ROOT, entries).unwrap();
        let opened = nodes.open(&root, 32).unwrap();
        assert!(opened.has_parts());
        assert!(matches!(
            nodes.change_part(&opened, 0, vec![(right, vec![3])]),
            Err(TrieError::Node)
        ));
        assert!(nodes.change_part(&opened, 16, Vec::new()).is_err());
        assert!(
            nodes
                .change_part(&opened, 0, vec![(vec![0; 31], vec![1])])
                .is_err()
        );
        assert_eq!(nodes.get(&root, &left), Ok(Some(vec![1])));
    }

    #[test]
    fn rejects_mixed_key_lengths_before_partitioning() {
        let mut nodes = Nodes::new();
        let edits = vec![(vec![0; 32], vec![1]), (vec![0x10; 31], vec![2])];
        assert_eq!(
            nodes.update(&EMPTY_ROOT, edits.clone()),
            Err(TrieError::Node)
        );
        assert_eq!(
            nodes.update_all(vec![(EMPTY_ROOT, edits); 32]),
            Err(TrieError::Node)
        );
    }

    fn next(seed: &mut u64) -> u64 {
        *seed ^= *seed << 13;
        *seed ^= *seed >> 7;
        *seed ^= *seed << 17;
        *seed
    }

    /// Somebody who has the nodes of another thread can use several threads too, and these
    /// also find what is only on disk, or has only just been added.
    #[test]
    fn others_share_again() {
        let folder = std::env::temp_dir().join(format!("trie-share-{}", std::process::id()));
        let folder = folder.to_str().unwrap();
        let _ = std::fs::remove_dir_all(folder);
        let changes = |start: u64, count: u64, value: u8| {
            let mut changes = Vec::new();
            for number in start..start + count {
                changes.push((keccak256(&number.to_be_bytes()).to_vec(), vec![value; 40]));
            }
            changes
        };
        let mut nodes = Nodes::new();
        let root = nodes.update(&EMPTY_ROOT, changes(0, 3000, 1)).unwrap();
        let (mut disk, _) = Disk::open(folder).unwrap();
        nodes.write(&mut disk, &root, None).unwrap();
        disk.commit(b"").unwrap();
        forget_all(&mut nodes);
        nodes.set_disk(disk);
        assert!(nodes.is_empty());

        let mut alone = nodes.share().unwrap();
        let one = alone.update(&root, changes(100, 500, 2)).unwrap();
        let two = alone.update(&one, changes(500, 500, 3)).unwrap();
        let mut several = nodes.share().unwrap();
        let found = several.update_all(vec![(root, changes(100, 500, 2))]);
        assert_eq!(found, Ok(vec![one]));
        // The new nodes are those of `several`, and not of `nodes`.
        assert!(nodes.is_empty());
        let found = several.update_all(vec![(one, changes(500, 500, 3))]);
        assert_eq!(found, Ok(vec![two]));
        assert!(several.share().is_err());
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn others_keep_their_nodes_without_a_copy() {
        let mut seed = 41;
        let mut nodes = Nodes::new();
        let first = add_some(&mut nodes, &EMPTY_ROOT, &mut seed);
        let mut held = nodes.share().unwrap();
        let count = nodes.len();

        // What comes now doesn't go to the other one, and nothing is copied for that.
        let mut other = nodes.share().unwrap();
        let second = other.update(&first, some_changes(&mut seed)).unwrap();
        nodes.add_own(other.into_own());
        assert!(Arc::ptr_eq(&nodes.encoded, &held.encoded));
        assert!(nodes.len() > count && nodes.late.len() == nodes.len() - count);
        assert!(all_values(&mut nodes, &second).is_ok());
        assert!(all_values(&mut held, &first).is_ok());
        assert_eq!(held.len(), count);
        assert!(all_values(&mut held, &second).is_err());

        // A later one gets both, and stays as it is as well.
        let mut later = nodes.share().unwrap();
        let mut other = nodes.share().unwrap();
        let third = other.update(&second, some_changes(&mut seed)).unwrap();
        nodes.add_own(other.into_own());
        assert!(Arc::ptr_eq(&nodes.encoded, &held.encoded));
        assert!(all_values(&mut later, &second).is_ok());
        assert!(all_values(&mut later, &third).is_err());
        assert!(all_values(&mut nodes, &third).is_ok());

        // The nodes are what they would be without any other thread.
        let mut alone = Nodes::new();
        let mut seed = 41;
        let mut root = EMPTY_ROOT;
        for step in 0..3 {
            root = match step {
                0 => add_some(&mut alone, &root, &mut seed),
                _ => alone.update(&root, some_changes(&mut seed)).unwrap(),
            };
        }
        assert_eq!(root, third);
        assert_eq!(sorted_nodes(&nodes), sorted_nodes(&alone));

        // Nodes that are there already don't come twice, whoever has them.
        let all = sorted_nodes(&nodes);
        for raw in all.values() {
            nodes.add(raw.clone());
        }
        assert_eq!(sorted_nodes(&nodes), all);
        drop((held, later));
        for raw in all.values() {
            nodes.add(raw.clone());
        }
        assert_eq!(sorted_nodes(&nodes), all);

        // They come together once nobody else has them.
        let mut other = nodes.share().unwrap();
        let fourth = other.update(&third, some_changes(&mut seed)).unwrap();
        nodes.add_own(other.into_own());
        assert!(nodes.late.is_empty());
        assert!(all_values(&mut nodes, &fourth).is_ok());
        assert!(all_values(&mut nodes, &first).is_ok());
    }

    #[test]
    fn late_nodes_can_go_again() {
        let mut seed = 43;
        let mut nodes = Nodes::new();
        let first = add_some(&mut nodes, &EMPTY_ROOT, &mut seed);
        let before = sorted_nodes(&nodes);
        let mut held = nodes.share().unwrap();

        // A trial forgets those that have come, and no others.
        nodes.start_trial();
        let second = nodes.update(&first, some_changes(&mut seed)).unwrap();
        assert!(!nodes.late.is_empty());
        nodes.end_trial();
        assert_eq!(sorted_nodes(&nodes), before);
        assert!(Arc::ptr_eq(&nodes.encoded, &held.encoded));
        assert!(all_values(&mut nodes, &second).is_err());

        // A trie moves with its late nodes.
        let second = nodes.update(&first, some_changes(&mut seed)).unwrap();
        assert!(!nodes.late.is_empty());
        let mut kept = Nodes::new();
        let mut moved = nodes.move_to(&mut kept, &second).unwrap();
        nodes.keep_only(kept);
        let mut values = all_values(&mut nodes, &second).unwrap();
        moved.sort();
        values.sort();
        assert_eq!(moved, values);
        assert!(all_values(&mut nodes, &first).is_err());
        assert!(all_values(&mut held, &first).is_ok());

        // The same with all nodes at once.
        let mut other = nodes.share().unwrap();
        nodes.update(&second, some_changes(&mut seed)).unwrap();
        assert!(!nodes.late.is_empty());
        let (count, listed) = (nodes.len(), nodes.values().unwrap().len());
        let all = nodes.into_encoded();
        assert_eq!(all.len(), count);
        assert!(listed > values.len());
        assert!(all_values(&mut other, &second).is_ok());
    }

    #[test]
    fn late_nodes_go_to_the_disk() {
        let folder = std::env::temp_dir().join(format!("trie-late-{}", std::process::id()));
        let folder = folder.to_str().unwrap();
        let (mut disk, _) = Disk::open(folder).unwrap();
        let mut seed = 47;
        let mut nodes = Nodes::new();
        assert!(nodes.is_empty());
        let held = nodes.share().unwrap();
        let root = add_some(&mut nodes, &EMPTY_ROOT, &mut seed);
        assert!(nodes.encoded.is_empty() && !nodes.is_empty());
        let all = sorted_nodes(&nodes);
        let raw = nodes.raw_once(&root, Near::default()).unwrap();
        assert_eq!(keccak256(&raw), root);

        // If the disk fails, all of them stay in memory.
        let values = nodes.values().unwrap();
        nodes.write(&mut disk, &root, None).unwrap();
        disk.forget();
        assert_eq!(sorted_nodes(&nodes), all);

        // Otherwise they are there, and no longer in memory.
        nodes.write(&mut disk, &root, None).unwrap();
        disk.commit(b"").unwrap();
        forget_all(&mut nodes);
        assert!(nodes.is_empty());
        nodes.set_disk(disk);
        assert_eq!(all_values(&mut nodes, &root).unwrap().len(), values.len());
        drop(held);
        std::fs::remove_dir_all(folder).unwrap();
    }

    fn leaf(path: &[u8], size: usize) -> Vec<u8> {
        encode_node(&Node::Leaf(path.to_vec(), vec![7; size], Near::default()))
    }

    fn some_changes(seed: &mut u64) -> Changes {
        let mut changes = Vec::new();
        for _ in 0..200 {
            let key = keccak256(&[(next(seed) % 250) as u8]).to_vec();
            changes.push((
                key,
                vec![(next(seed) % 255) as u8 + 1; 1 + (next(seed) % 60) as usize],
            ));
        }
        changes
    }

    fn add_some(nodes: &mut Nodes, root: &Hash, seed: &mut u64) -> Hash {
        nodes.update(root, some_changes(seed)).unwrap()
    }

    fn forget_all(nodes: &mut Nodes) {
        let mut reached = nodes.start_forgetting().end();
        nodes.end_forgetting(Some(&mut reached));
    }

    fn sorted_nodes(nodes: &Nodes) -> BTreeMap<Hash, Vec<u8>> {
        let mut all = BTreeMap::new();
        for (hash, raw) in nodes.encoded.iter().chain(nodes.late.iter()) {
            assert_eq!(all.insert(*hash, raw.clone()), None);
        }
        all
    }

    /// The values of all leaves below a root.
    fn all_values(nodes: &mut Nodes, root: &Hash) -> Result<Vec<Vec<u8>>, TrieError> {
        let mut values = Vec::new();
        let mut links = vec![link_to(root)];
        while let Some(link) = links.pop() {
            match nodes.node(&link)? {
                None => {}
                Some(Node::Leaf(_, value, _)) => values.push(value),
                Some(Node::Extension(_, next)) => links.push(next),
                Some(Node::Branch(all)) => links.extend(all),
            }
        }
        Ok(values)
    }

    /// Changes the parts of tries on nodes of their own, and compares that with one update.
    #[test]
    fn changes_tries_in_parts() {
        let mut seed = 0x9abc_def1_1234_5678u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut with_parts = 0;
        for run in 0..60 {
            let mut nodes = Nodes::new();
            let few = 1 + run % 40;
            let mut key = || keccak256(&(next() % (4 * few)).to_be_bytes()).to_vec();
            let first: Changes = (0..few)
                .map(|index| (key(), vec![index as u8 + 1; 40]))
                .collect();
            let root = nodes.update(&EMPTY_ROOT, first).unwrap();
            // Many of them remove something, so that branches go away too.
            let changes: Changes = (0..2 * few)
                .map(|index| match index % 3 {
                    0 => (key(), vec![index as u8; 33]),
                    _ => (key(), Vec::new()),
                })
                .collect();
            let wanted = nodes.clone().update(&root, changes.clone()).unwrap();
            let opened = nodes.open(&root, 32).unwrap();
            if !opened.has_parts() {
                assert!(nodes.change_part(&opened, 0, changes).is_err());
                continue;
            }
            with_parts += 1;
            let mut parts = Vec::new();
            let mut made = Vec::new();
            for nibble in 0..16 {
                let is_there = |key: &[u8]| (key[0] >> 4) as usize == nibble;
                let mut some = changes.clone();
                some.retain(|(key, _)| is_there(key));
                let mut own = nodes.share().unwrap();
                parts.push(own.change_part(&opened, nibble, some).unwrap());
                made.push(own.take_own());
            }
            for own in made {
                nodes.add_own(own);
            }
            assert_eq!(nodes.close(&opened, parts).unwrap(), wanted);
            nodes.update(&wanted, vec![(key(), vec![1; 50])]).unwrap();
        }
        assert!(with_parts > 30);
    }

    /// Changes a trie at random, and compares it with one that is built anew.
    #[test]
    fn updates_agree_with_whole_tries() {
        let mut seed = 0x1234_5678_9abc_def1;
        let mut run = 0;
        while run < 60 {
            let mut nodes = Nodes::new();
            let mut root = EMPTY_ROOT;
            let mut entries: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
            // Keys that differ in few bits make every shape of node.
            let mask = [0x11, 0x13, 0xf1, 0xff][run % 4];
            let mut step = 0;
            while step < 40 {
                let mut changes = Vec::new();
                let mut left = next(&mut seed) % 6;
                while left > 0 {
                    let bits = next(&mut seed);
                    let key = vec![bits as u8 & mask, (bits >> 8) as u8 & mask, 7];
                    let size = [0, 0, 1, 40][(bits >> 16) as usize % 4];
                    let value = vec![(bits >> 24) as u8 | 1; size];
                    if value.is_empty() {
                        entries.remove(&key);
                    } else {
                        entries.insert(key.clone(), value.clone());
                    }
                    changes.push((key, value));
                    left -= 1;
                }
                root = nodes.update(&root, changes).unwrap();
                let mut whole = Trie::new();
                for (key, value) in &entries {
                    whole.insert(key, value.clone());
                    assert_eq!(nodes.get(&root, key), Ok(Some(value.clone())));
                }
                assert_eq!(root, whole.root());
                assert_eq!(nodes.get(&root, &[2, 2, 2]), Ok(None));
                step += 1;
            }
            run += 1;
        }
    }

    #[test]
    fn says_which_node_is_missing() {
        let mut nodes = Nodes::new();
        let mut changes = Vec::new();
        for key in 0..20u8 {
            changes.push((vec![key, key], vec![key + 1; 40]));
        }
        let root = nodes.update(&EMPTY_ROOT, changes).unwrap();
        let mut part = Nodes::new();
        assert_eq!(part.get(&root, &[1, 1]), Err(TrieError::Missing(root)));
        part.add(nodes.encoded.get(&root).unwrap().clone());
        assert_eq!(part.get(&root, &[0x21, 1]), Ok(None));
        assert!(part.get(&root, &[1, 1]).is_err());
        assert!(part.update(&root, vec![(vec![1, 1], vec![9])]).is_err());
    }

    /// Places can only come from this program itself.
    #[test]
    fn refuses_places_from_outside() {
        let mut nodes = Nodes::new();
        let root = add_some(&mut nodes, &EMPTY_ROOT, &mut 53);
        let raw = nodes.raw_once(&root, Near::default()).unwrap();
        let count = parts_below(&raw).unwrap().0.len();
        let placed = with_places(&raw, &vec![7; count]);
        assert_eq!(placed.len(), raw.len() + 8 * count);
        assert_eq!(plain(&placed), raw);
        for (_, near) in parts_below(&placed).unwrap().0 {
            assert_eq!(near, 7);
        }
        assert!(decode_node(&placed).is_err());
        assert!(decode_held(&placed[..placed.len() - 1]).is_err());
        assert!(decode_held(&with_places(&raw, &vec![7; count + 1])).is_err());

        let mut other = Nodes::new();
        let hash = other.add(placed.clone());
        assert_eq!(hash, keccak256(&placed));
        assert_eq!(other.get(&hash, &[0; 32]), Err(TrieError::Node));
        // The disk has it under the hash of the node.
        assert_eq!(without_places(&root, placed.clone()), raw);
        assert_eq!(without_places(&hash, placed.clone()), placed);
    }

    #[test]
    fn refuses_padding_that_isnt_zero() {
        let mut raw = leaf(&[1, 2, 1, 2], 40);
        assert!(decode_node(&raw).is_ok());
        assert_eq!(raw[2], 0x20);
        raw[2] = 0x28;
        assert!(decode_node(&raw).is_err());
    }

    /// Anyone can make up nodes, and then also the root that leads to them.
    #[test]
    fn refuses_paths_of_another_length() {
        for length in [1, 2, 3, 5, 6] {
            let mut nodes = Nodes::new();
            let mut path = vec![1, 2, 1, 2, 1, 2];
            path.truncate(length);
            let root = nodes.add(leaf(&path, 40));
            let bad = Err(TrieError::Node);
            assert_eq!(nodes.get(&root, &[0x12, 0x12]), bad.clone().map(Some));
            for key in [0x12, 0x21] {
                let changes = vec![(vec![key, 0x12], vec![1]), (vec![key, 0x13], vec![1])];
                assert_eq!(nodes.update(&root, changes).map(|_| Vec::new()), bad);
            }
        }
    }

    /// The same with other things that no right trie has.
    #[test]
    fn refuses_nodes_that_are_in_the_wrong_place() {
        let bad = Err(TrieError::Node);
        let key = vec![0x12, 0x12];

        // A node that is so short that it belongs inside of the one above it.
        let mut nodes = Nodes::new();
        let mut links = vec![Link::Empty; 16];
        links[1] = link_to(&nodes.add(leaf(&[2, 1, 2], 3)));
        links[2] = link_to(&nodes.add(leaf(&[2, 1, 2], 40)));
        let root = nodes.add(encode_node(&Node::Branch(links)));
        assert_eq!(nodes.get(&root, &key), bad);
        assert_eq!(nodes.get(&root, &[0x22, 0x12]), Ok(Some(vec![7; 40])));
        let change = vec![(key.clone(), vec![1])];
        assert_eq!(nodes.update(&root, change), Err(TrieError::Node));

        // An extension that leads to a leaf.
        let mut nodes = Nodes::new();
        let link = link_to(&nodes.add(leaf(&[1, 2], 40)));
        let root = nodes.add(encode_node(&Node::Extension(vec![1, 2], link)));
        assert_eq!(nodes.get(&root, &key), bad);
        assert_eq!(nodes.proof(&root, &key), Err(TrieError::Node));
        let change = vec![(key.clone(), vec![1])];
        assert_eq!(nodes.update(&root, change), Err(TrieError::Node));

        // A leaf of another length that is left alone when the one beside it goes.
        for (path, fits) in [(vec![2, 1, 2], true), (vec![2, 1], false)] {
            let mut nodes = Nodes::new();
            let mut links = vec![Link::Empty; 16];
            links[1] = link_to(&nodes.add(leaf(&[2, 1, 2], 40)));
            links[2] = link_to(&nodes.add(leaf(&path, 40)));
            let root = nodes.add(encode_node(&Node::Branch(links)));
            let change = vec![(key.clone(), Vec::new())];
            assert_eq!(nodes.update(&root, change).is_ok(), fits);
        }
    }

    /// Removing an absent key can rebuild the very leaf we read from disk.
    #[test]
    fn witness_keeps_a_disk_leaf_read_before_it_is_rebuilt() {
        let dir = std::env::temp_dir().join(format!("trie-witness-{}", std::process::id()));
        let (mut disk, _) = Disk::open(dir.to_str().unwrap()).unwrap();
        let mut nodes = Nodes::new();
        let entries = vec![(vec![1], vec![7; 40])];
        let root = nodes.update(&EMPTY_ROOT, entries).unwrap();
        nodes.write(&mut disk, &root, None).unwrap();
        disk.commit(b"parent").unwrap();
        forget_all(&mut nodes);
        nodes.set_disk(disk);

        let remove = vec![(vec![2], Vec::new())];
        nodes.start_trial();
        nodes.start_uses();
        assert_eq!(nodes.update(&root, remove.clone()), Ok(root));
        let witness = nodes.take_uses().unwrap();
        nodes.end_trial();
        assert!(nodes.is_empty());
        drop(nodes);
        std::fs::remove_dir_all(dir).unwrap();

        let mut replay = Nodes::new();
        for raw in witness {
            replay.add(raw);
        }
        assert_eq!(replay.update(&root, remove), Ok(root));
    }

    /// One trie gets a node that another one has had already. Whoever begins with the other one
    /// doesn't know it yet.
    #[test]
    fn witness_has_a_node_that_comes_again_elsewhere() {
        let dir = std::env::temp_dir().join(format!("trie-again-{}", std::process::id()));
        let (mut disk, _) = Disk::open(dir.to_str().unwrap()).unwrap();
        let mut nodes = Nodes::new();
        let same = (vec![0x22, 0x12], vec![7; 40]);
        let gone = (vec![0x12, 0x12], vec![8; 40]);
        let old = nodes
            .update(&EMPTY_ROOT, vec![same.clone(), gone.clone()])
            .unwrap();
        nodes.write(&mut disk, &old, None).unwrap();
        disk.commit(b"parent").unwrap();
        forget_all(&mut nodes);
        nodes.set_disk(disk);

        let more = vec![same, (vec![0x32, 0x12], vec![9; 40])];
        let removes = vec![(gone.0, Vec::new())];
        nodes.start_trial();
        nodes.start_uses();
        let new = nodes.update(&EMPTY_ROOT, more).unwrap();
        let left = nodes.update(&old, removes.clone()).unwrap();
        let witness = nodes.take_uses().unwrap();
        nodes.end_trial();
        assert_ne!(new, left);
        drop(nodes);
        std::fs::remove_dir_all(dir).unwrap();

        let mut replay = Nodes::new();
        for raw in witness {
            replay.add(raw);
        }
        assert_eq!(replay.update(&old, removes), Ok(left));
    }

    /// A node created first can be rebuilt without a witness, even if later read.
    #[test]
    fn witness_omits_a_node_first_created_in_the_trial() {
        let mut nodes = Nodes::new();
        nodes.start_trial();
        nodes.start_uses();
        let root = nodes
            .update(&EMPTY_ROOT, vec![(vec![1], vec![7; 40])])
            .unwrap();
        assert_eq!(nodes.get(&root, &[1]), Ok(Some(vec![7; 40])));
        assert!(nodes.take_uses().unwrap().is_empty());
        nodes.end_trial();
        assert!(nodes.is_empty());
    }

    /// What somebody else needs to do the same must not have nodes that come from it.
    #[test]
    fn notes_no_use_of_new_nodes() {
        let mut nodes = Nodes::new();
        let (first, second) = (vec![0x12, 0x12], vec![0x22, 0x12]);
        let entries = vec![(first.clone(), vec![7; 40]), (second.clone(), vec![8; 40])];
        let root = nodes.update(&EMPTY_ROOT, entries).unwrap();
        // The first one's new value is in another state too.
        let entries = vec![(first.clone(), vec![9; 40]), (second.clone(), vec![8; 40])];
        nodes.update(&EMPTY_ROOT, entries).unwrap();
        nodes.start_trial();
        nodes.start_uses();
        let changes = vec![(first, vec![9; 40]), (second, Vec::new())];
        nodes.update(&root, changes).unwrap();
        // The branch and both leaves under it.
        assert_eq!(nodes.take_uses().unwrap().len(), 3);
    }

    /// Several threads have to give the same tries as one, also where most of a trie goes
    /// away.
    #[test]
    fn changes_many_tries_at_once() {
        let mut seed = 7;
        let mut one = Nodes::new();
        let mut many = Nodes::new();
        many.set_crew(&Arc::new(Crew::new()));
        let mut drafts = Nodes::new();
        let mut roots = vec![EMPTY_ROOT; 5];
        for round in 0..60 {
            let mut tries = Vec::new();
            for (index, root) in roots.iter().enumerate() {
                // Keys with few different starts make tries of many shapes.
                let count = [0, 3, 70, 400, 900][index];
                let mut changes = Vec::new();
                for _ in 0..count {
                    let mut key = [0u8; 8];
                    let kinds = [2, 17, 256][round % 3];
                    key[0] = (next(&mut seed) % kinds) as u8;
                    key[7] = (next(&mut seed) % 256) as u8;
                    let mut value = Vec::new();
                    if next(&mut seed) % 5 >= round as u64 / 3 % 5 {
                        value =
                            vec![next(&mut seed) as u8 | 1; 1 + (next(&mut seed) % 40) as usize];
                    }
                    changes.push((key.to_vec(), value));
                }
                tries.push((*root, changes));
            }
            let mut wanted = Vec::new();
            for (root, changes) in tries.clone() {
                wanted.push(one.update(&root, changes).unwrap());
            }
            // The same with somebody who does that ahead, in two steps.
            let mut drafter = Drafter::new(&drafts.share().unwrap());
            let (always, never) = (|| true, || false);
            let stopped = drafter.change(tries.clone(), 4, &always);
            assert!(stopped.iter().all(Option::is_none));
            let halves = tries.iter().map(|(root, changes)| {
                let half = changes[..changes.len() / 2].to_vec();
                (*root, half)
            });
            let halves = drafter.change(halves.collect(), 4, &never);
            let _ = drafter.made();
            let mut rest = Vec::new();
            for (root, (_, changes)) in halves.into_iter().zip(&tries) {
                rest.push((root.unwrap(), changes.clone()));
            }
            let drafted = drafter.change(rest, 4, &never);
            let drafted: Vec<Hash> = drafted.into_iter().flatten().collect();
            assert_eq!(drafted, wanted);
            // They come as a whole, or one by one if others have come meanwhile.
            if round % 3 == 2 {
                drafts.add(vec![round as u8; 50]);
            }
            drafts.adopt(drafter.made().unwrap());
            if round % 2 == 0 {
                drop(drafter);
                drafts.settle();
                assert!(drafts.late.is_empty());
            }
            assert_eq!(many.update_all(tries).unwrap(), wanted);
            roots = wanted;
        }
        // All nodes of the last tries are there.
        let (mut kept, mut kept_drafts) = (Nodes::new(), Nodes::new());
        for root in &roots {
            many.move_to(&mut kept, root).unwrap();
            drafts.move_to(&mut kept_drafts, root).unwrap();
        }
    }

    /// Nothing is different if so many nodes come at once that several threads put them away: a
    /// trial leaves none of them behind, and old ones that come again stay.
    #[test]
    fn others_put_nodes_away() {
        let key = |number: u64| keccak256(&number.to_be_bytes()).to_vec();
        let changes = |value: u8| (0..3000).map(move |n| (key(n), vec![value; 40]));
        let change = |nodes: &mut Nodes, root: Hash, value: u8| {
            let tries = vec![(root, changes(value).collect())];
            nodes.update_all(tries).map(|roots| roots[0])
        };
        let mut nodes = Nodes::new();
        nodes.set_crew(&Arc::new(Crew::new()));
        let old = change(&mut nodes, EMPTY_ROOT, 1).unwrap();
        let new = change(&mut nodes, old, 2).unwrap();
        let all = nodes.len();
        assert!(all > 2 * FEWEST_TOGETHER);

        nodes.start_trial();
        let other = change(&mut nodes, new, 3).unwrap();
        assert_eq!(nodes.get(&other, &key(7)), Ok(Some(vec![3; 40])));
        assert!(nodes.len() > all + FEWEST_TOGETHER);
        nodes.end_trial();
        assert_eq!(nodes.len(), all);

        let mut reach = nodes.start_forgetting();
        reach.reach(&new).unwrap();
        assert_eq!(change(&mut nodes, new, 1), Ok(old));
        nodes.end_forgetting(Some(&mut reach.end()));
        for number in 0..3000 {
            assert_eq!(nodes.get(&old, &key(number)), Ok(Some(vec![1; 40])));
            assert_eq!(nodes.get(&new, &key(number)), Ok(Some(vec![2; 40])));
        }
    }

    /// If one of the threads can't do its part of a trie, or doesn't come to it, then there is no
    /// root, and no trouble for the other tries.
    #[test]
    fn needs_all_parts_of_a_trie() {
        let key = |number: u64| keccak256(&number.to_be_bytes()).to_vec();
        let changes = |from: u64, count: u64, value: u8| {
            let numbers = from..from + count;
            numbers
                .map(|n| (key(n), vec![value; 40]))
                .collect::<Vec<_>>()
        };
        let mut nodes = Nodes::new();
        nodes.set_crew(&Arc::new(Crew::new()));
        let large = nodes.update(&EMPTY_ROOT, changes(0, 2000, 1)).unwrap();
        let small = nodes.update(&EMPTY_ROOT, changes(5000, 9, 1)).unwrap();
        let tries = vec![
            (large, changes(0, 2000, 2)),
            (small, changes(5000, 9, 2)),
            (large, changes(1000, 2000, 2)),
        ];
        let mut one = nodes.clone();
        let wanted = tries.iter().cloned();
        let wanted: Vec<Hash> = wanted.map(|(r, c)| one.update(&r, c).unwrap()).collect();

        let (mut some, mut none) = (0, 0);
        for most in 0..40 {
            let calls = AtomicUsize::new(0);
            let is_over = || calls.fetch_add(1, Ordering::Relaxed) >= most;
            let mut drafter = Drafter::new(&nodes.share().unwrap());
            let made = drafter.change(tries.clone(), 4, &is_over);
            for (made, wanted) in made.iter().zip(&wanted) {
                assert!(made.is_none_or(|made| made == *wanted));
                some += made.is_some() as usize;
                none += made.is_none() as usize;
            }
        }
        assert!(some > 9 && none > 9, "{some} {none}");

        // The first node of the large trie has 16 hashes, and this one takes the last of them.
        let first = nodes.held(&large).unwrap();
        let lost = Hash::try_from(&first[first.len() - 33..first.len() - 1]).unwrap();
        let late = nodes.late.remove(&lost).is_some();
        assert!(Arc::make_mut(&mut nodes.encoded).remove(&lost).is_some() || late);
        let mut drafter = Drafter::new(&nodes.share().unwrap());
        let made = drafter.change(tries.clone(), 4, &|| false);
        assert_eq!(made, vec![None, Some(wanted[1]), None]);
        drop(drafter);
        assert_eq!(nodes.update_all(tries), Err(TrieError::Missing(lost)));
    }

    /// A draft can need nodes that were there already, and that no trie needed any more. They
    /// stay, whether or not others have come since it began.
    #[test]
    fn keeps_what_a_draft_has_found() {
        let key = |number: u64| keccak256(&number.to_be_bytes()).to_vec();
        let changes = |value: u8| {
            (0..200)
                .map(|n| (key(n), vec![value; 40]))
                .collect::<Vec<_>>()
        };
        for has_more in [false, true] {
            let mut nodes = Nodes::new();
            let old = nodes.update(&EMPTY_ROOT, changes(1)).unwrap();
            let new = nodes.update(&old, changes(2)).unwrap();
            let mut reach = nodes.start_forgetting();
            reach.reach(&new).unwrap();
            let mut drafter = Drafter::new(&nodes.share().unwrap());
            let roots = drafter.change(vec![(new, changes(1))], 1, &|| false);
            assert_eq!(roots, vec![Some(old)]);
            if has_more {
                nodes.add(vec![7; 50]);
            }
            nodes.adopt(drafter.made().unwrap());
            drop(drafter);
            nodes.end_forgetting(Some(&mut reach.end()));
            for number in 0..200 {
                assert_eq!(nodes.get(&old, &key(number)), Ok(Some(vec![1; 40])));
            }
        }
    }

    /// While others look for the nodes that no trie needs, a node that comes again stays,
    /// also if it was there already.
    #[test]
    fn forgets_what_doesnt_come_again() {
        let changes = |value: u8| {
            let mut changes = Vec::new();
            for number in 0..200u64 {
                changes.push((keccak256(&number.to_be_bytes()).to_vec(), vec![value; 40]));
            }
            changes
        };
        let key = |number: u64| keccak256(&number.to_be_bytes()).to_vec();
        let mut nodes = Nodes::new();
        let old = nodes.update(&EMPTY_ROOT, changes(1)).unwrap();
        let new = nodes.update(&old, changes(2)).unwrap();
        let all = nodes.len();
        let mut reach = nodes.start_forgetting();
        assert!(nodes.is_forgetting());
        reach.reach(&new).unwrap();
        // Meanwhile the old trie comes again, with nodes that are there already.
        assert_eq!(nodes.update(&new, changes(1)).unwrap(), old);
        let mut reached = reach.end();
        assert!(reached.now.len() < all);
        nodes.end_forgetting(Some(&mut reached));
        assert!(!nodes.is_forgetting());
        assert_eq!(nodes.len(), all);
        for number in 0..200 {
            assert_eq!(nodes.get(&old, &key(number)), Ok(Some(vec![1; 40])));
            assert_eq!(nodes.get(&new, &key(number)), Ok(Some(vec![2; 40])));
        }
        // Now nothing comes again, and those of the old trie go.
        let mut reach = nodes.start_forgetting();
        reach.reach(&new).unwrap();
        nodes.end_forgetting(Some(&mut reach.end()));
        assert!(nodes.len() < all);
        assert!(matches!(
            nodes.get(&old, &key(0)),
            Err(TrieError::Missing(_))
        ));
        for number in 0..200 {
            assert_eq!(nodes.get(&new, &key(number)), Ok(Some(vec![2; 40])));
        }
        // With no answer, nothing goes.
        let reach = nodes.start_forgetting();
        drop(reach);
        let before = nodes.len();
        nodes.end_forgetting(None);
        assert_eq!(nodes.len(), before);
    }

    /// Tries change while somebody writes one of them to the disk and finds what others need.
    #[test]
    fn changes_while_others_go() {
        let folder = std::env::temp_dir().join(format!("trie-apart-{}", std::process::id()));
        let folder = folder.to_str().unwrap();
        let _ = std::fs::remove_dir_all(folder);
        let (disk, _) = Disk::open(folder).unwrap();
        let mut seed = 53;
        let mut nodes = Nodes::new();
        nodes.set_disk(disk);
        let mut roots = vec![EMPTY_ROOT];
        let mut most_late = 0;
        for round in 0..60 {
            // The first of the last four roots goes to the disk, and those before it go.
            for _ in 0..3 {
                roots.push(add_some(&mut nodes, &roots[roots.len() - 1], &mut seed));
            }
            let kept = roots.split_off(roots.len() - 3);
            roots = kept;
            let sure = roots[0];
            let mut disk = nodes.disk().unwrap().start_apart().unwrap();
            let held = nodes.clone();
            let mut add = |nodes: &mut Nodes, roots: &mut Vec<Hash>| {
                if next(&mut seed) % 3 > 0 {
                    let from = next(&mut seed) as usize % roots.len();
                    roots.push(add_some(nodes, &roots[from], &mut seed));
                }
            };
            add(&mut nodes, &mut roots);
            let written = held.write(&mut disk, &sure, None).unwrap();
            disk.commit(b"").unwrap();
            drop(held);
            add(&mut nodes, &mut roots);
            nodes.disk().unwrap().end_apart(Some(disk));
            add(&mut nodes, &mut roots);

            let mut reach = nodes.start_forgetting();
            reach.leave_out(written.clone());
            let needed = roots.clone();
            add(&mut nodes, &mut roots);
            for root in &needed {
                reach.reach(root).unwrap();
            }
            // Somebody who still has all of them changes nothing.
            let other = (round % 2 == 0).then(|| nodes.clone());
            add(&mut nodes, &mut roots);
            most_late = std::cmp::max(most_late, nodes.late.len());
            let mut reached = reach.end();
            nodes.end_forgetting(Some(&mut reached));
            drop(other);

            for hash in &written {
                assert!(nodes.held(hash).is_none());
            }
            // Only what came meanwhile can be there without need.
            let mut some = nodes.start_forgetting();
            for root in &roots {
                some.reach(root).unwrap();
                all_values(&mut nodes, root).unwrap();
            }
            assert!(some.end().now.len() <= sorted_nodes(&nodes).len());
            nodes.end_forgetting(None);
        }
        assert!(most_late > 0);
        drop(nodes);
        let (disk, _) = Disk::open(folder).unwrap();
        let mut nodes = Nodes::on(disk);
        all_values(&mut nodes, &roots[0]).unwrap();
        std::fs::remove_dir_all(folder).unwrap();
    }
}
