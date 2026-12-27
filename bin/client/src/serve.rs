// Parts of states for other nodes. Any of them can ask for as much as it likes, so each
// answer has a limit for its size, for what is read for it, and for the time.

use std::sync::MutexGuard;
use std::thread;
use std::time::{Duration, Instant};

use node::Node;

use p2p::snap::{AccountRequest, Entries, NodeRequest, SlotRequest};
use trie::{Walk, read_path};

use crate::Shared;

type Hash = [u8; 32];
type Proof = Vec<Vec<u8>>;

/// About the most bytes in an answer, however many somebody wants.
const MOST_BYTES: u64 = 2 << 20;
/// How many nodes of tries are read for an answer with such nodes.
const MOST_READS: usize = 16 * 1024;
/// After so many milliseconds an answer ends with what it has.
const MOST_TIME: u64 = 4_000;
/// After so many milliseconds others get their turn with the node. A disk may need some for
/// each entry, and a consensus client gives up after a second.
const MOST_HELD: u64 = 10;

/// The node for one answer, which takes it many times.
pub struct Turns<'a> {
    shared: &'a Shared,
    /// When this turn has begun.
    since: Instant,
}

impl<'a> Turns<'a> {
    pub fn new(shared: &'a Shared) -> Turns<'a> {
        Turns {
            shared,
            since: Instant::now(),
        }
    }

    fn is_over(&self) -> bool {
        self.since.elapsed().as_millis() as u64 >= MOST_HELD
    }

    pub fn node(&mut self) -> MutexGuard<'a, Node> {
        if !self.is_over() {
            return self.shared.node_after_others();
        }
        thread::sleep(Duration::from_millis(1));
        let node = self.shared.node_after_others();
        self.since = Instant::now();
        node
    }
}

fn is_late(start: &Instant) -> bool {
    start.elapsed().as_millis() as u64 >= MOST_TIME
}

/// Entries of a trie and their size.
struct Read {
    entries: Entries,
    size: u64,
    /// Whether this may have ended before the last entry of the trie.
    is_cut: bool,
}

/// Reads from `start` on, until an entry reaches `end` or all have more than `most`
/// bytes. There is always at least one, if the trie has one.
fn read(
    turns: &mut Turns,
    root: &Hash,
    start: &Hash,
    end: &Hash,
    most: u64,
    change: impl Fn(Vec<u8>) -> Option<Vec<u8>>,
) -> Option<Read> {
    let begin = Instant::now();
    let mut walk = Walk::new(root, start);
    let mut out = Read {
        entries: Vec::new(),
        size: 0,
        is_cut: true,
    };
    loop {
        let mut node = turns.node();
        loop {
            let (key, value) = match walk.next(node.nodes()).ok()? {
                Some(entry) => entry,
                None => {
                    out.is_cut = false;
                    return Some(out);
                }
            };
            let hash: Hash = key.try_into().ok()?;
            let value = change(value)?;
            out.size += (hash.len() + value.len()) as u64;
            out.entries.push((hash, value));
            if hash >= *end || out.size > most {
                return Some(out);
            }
            if turns.is_over() {
                break;
            }
        }
        drop(node);
        if is_late(&begin) {
            return Some(out);
        }
    }
}

/// The nodes on the ways to both ends of a range.
fn prove(turns: &mut Turns, root: &Hash, start: &Hash, entries: &Entries) -> Option<Proof> {
    let mut proof = turns.node().nodes().proof(root, start).ok()?;
    if let Some((last, _)) = entries.last() {
        let others = turns.node().nodes().proof(root, last).ok()?;
        for raw in others {
            if !proof.contains(&raw) {
                proof.push(raw);
            }
        }
    }
    Some(proof)
}

/// Accounts with their proof. Nothing if the state isn't here.
pub fn accounts(shared: &Shared, request: &AccountRequest) -> Option<(Entries, Proof)> {
    let mut turns = Turns::new(shared);
    if !turns.node().has_root(&request.root) {
        return None;
    }
    let most = std::cmp::min(request.most, MOST_BYTES);
    let AccountRequest {
        root, start, end, ..
    } = request;
    let slim = |account: Vec<u8>| node::slim(&account).ok();
    let found = read(&mut turns, root, start, end, most, slim)?;
    let proof = prove(&mut turns, root, start, &found.entries)?;
    Some((found.entries, proof))
}

/// The slots of accounts. Only for the last of them there can be a proof, if not all of
/// its slots are there.
pub fn slots(shared: &Shared, request: &SlotRequest) -> Option<(Vec<Entries>, Proof)> {
    let mut turns = Turns::new(shared);
    if !turns.node().has_root(&request.root) {
        return None;
    }
    let begin = Instant::now();
    let most = std::cmp::min(request.most, MOST_BYTES);
    let mut out = Vec::new();
    let mut size = 0;
    for (i, account) in request.accounts.iter().enumerate() {
        if i > 0 && (size >= most || is_late(&begin)) {
            break;
        }
        let root = turns.node().storage_root(&request.root, account)?;
        let (start, end) = if i == 0 {
            (request.start, request.end)
        } else {
            ([0; 32], [0xff; 32])
        };
        // With a bit more than wanted, fewer accounts are cut.
        let rest = (most + most / 10).saturating_sub(size);
        let found = read(&mut turns, &root, &start, &end, rest, Some)?;
        size += found.size;
        let mut proof = Vec::new();
        let is_last = found.is_cut || start != [0; 32];
        if is_last {
            proof = prove(&mut turns, &root, &start, &found.entries)?;
        }
        if !found.entries.is_empty() {
            out.push(found.entries);
        }
        if is_last {
            return Some((out, proof));
        }
    }
    Some((out, Vec::new()))
}

/// The codes with these hashes, without those that aren't here.
pub fn codes(shared: &Shared, hashes: &[Hash], most: u64) -> Vec<Vec<u8>> {
    let begin = Instant::now();
    let mut turns = Turns::new(shared);
    let most = std::cmp::min(most, MOST_BYTES);
    let mut out = Vec::new();
    let mut size = 0;
    for hash in hashes {
        let code = turns.node().find_code(hash);
        if let Some(code) = code {
            size += code.len() as u64;
            out.push(code);
        }
        if size > most || is_late(&begin) {
            break;
        }
    }
    out
}

/// Nodes of tries by the ways to them. One that isn't there is an empty string.
pub fn nodes(shared: &Shared, request: &NodeRequest) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut turns = Turns::new(shared);
    if !turns.node().has_root(&request.root) {
        return out;
    }
    let begin = Instant::now();
    let most = std::cmp::min(request.most, MOST_BYTES);
    let (mut size, mut reads) = (0, 0);
    for group in &request.groups {
        // With more than one, the first is an account.
        let (mut root, mut ways) = (request.root, &group[..]);
        if group.len() > 1 {
            let account: Hash = match group[0][..].try_into() {
                Ok(account) => account,
                Err(_) => continue,
            };
            reads += 8;
            root = match turns.node().storage_root(&request.root, &account) {
                Some(root) => root,
                None => continue,
            };
            ways = &group[1..];
        }
        for way in ways {
            let found = match read_path(way) {
                Some(path) => turns.node().nodes().node_at(&root, &path, &mut reads),
                None => Ok(None),
            };
            let raw = match found {
                Ok(raw) => raw.unwrap_or_default(),
                Err(_) => return out,
            };
            size += raw.len() as u64;
            out.push(raw);
            if size > most || reads >= MOST_READS || is_late(&begin) {
                return out;
            }
        }
    }
    out
}
