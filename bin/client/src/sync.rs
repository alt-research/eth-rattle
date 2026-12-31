// Gets the state after a recent block from other nodes, instead of running all blocks up
// to it.
//
// The consensus client vouches for the newest block, and so for all before it and for the
// roots of their states. Each part of a state that comes is checked against such a root,
// so nobody has to be trusted.
//
// Several threads get the accounts in ranges of their hashes, with their codes and slots.
// A node of a trie goes to the disk only after all that is below it. Those on the edges
// of the ranges, which have others below them, stay in memory and are used at the end,
// to go down from the root and get what is still missing.
//
// Now and then, and after the ranges, all that has come is made safe together with how far
// each range is, so that a restart goes on from there.
//
// Others keep only the states of the last blocks. If the sync takes longer than that, it
// goes on with the state after a newer block. The last step then finds what has changed.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use hashes::keccak256;
use node::{Healer, Missing, Part, Parts, Recovery, has_all};
use p2p::PublicKey;
use p2p::snap::{self, AccountRequest, Entries, NodeRequest, SlotRequest};
use trie::{Checked, check_range, write_path};

use crate::network::{Network, Peer, Wanted, lock, pause};
use crate::{Shared, tell};

type Hash = [u8; 32];

/// How many blocks the one with the state is before the newest. No change of the chain
/// reaches back so far, and others still have its state for a while.
pub const DISTANCE: usize = 64;
/// When it is so many before it, a newer one takes its place. Others have 128 states.
const MOST_DISTANCE: usize = 120;
/// The accounts are split by the first digit of their hashes.
const SHARES: usize = 16;
const WORKERS: usize = 16;
/// How many requests one other node has at a time. It answers one after another, so the next
/// ones are already there when it is done.
const MOST_ASKED: usize = 4;
/// How many bytes an answer may have, at first and at most.
const FIRST_SIZE: usize = 32 << 10;
const MOST_SIZE: usize = 512 << 10;
/// Nobody sends more than this for that.
const TOO_LARGE: usize = 2 << 20;
/// When an answer comes within so many milliseconds, the next can be larger.
const FAST: u64 = 2_000;
/// An answer that is smaller than this doesn't show how fast a node is.
const LEAST_SHOWN: usize = 32 << 10;
/// About how many microseconds a node needs for a KiB that has given nothing, at first and at
/// most.
const FAIL_COST: u64 = 2_000;
const MOST_COST: u64 = 1_000_000;
const STORAGES_AT_ONCE: usize = 512;
const CODES_AT_ONCE: usize = 64;
const NODES_AT_ONCE: usize = 384;
/// How many requests for nodes are under way at the end, when there are no ranges any more.
const ASKERS: usize = 16;
/// How many bytes of nodes from the edges are kept.
const MOST_SPARE: usize = 64 << 20;
/// For how many seconds a node that doesn't have the state isn't asked again.
const REST: u64 = 10;
/// After how many nodes or seconds what has come is made safe again.
const MOST_WAITING: usize = 2 << 20;
const SAVE_TIME: u64 = 600;
/// After so many seconds without anything new, the sync starts again.
const MOST_IDLE: u64 = 300;

/// The block whose state is wanted.
#[derive(Clone)]
struct Pivot {
    /// Its place among the headers.
    place: usize,
    hash: Hash,
    root: Hash,
}

impl Pivot {
    fn of(headers: &[Wanted]) -> Pivot {
        let place = headers.len().saturating_sub(1 + DISTANCE);
        let header = &headers[place].header;
        Pivot {
            place,
            hash: header.hash,
            root: header.state_root,
        }
    }
}

/// A part of all accounts.
struct Share {
    /// The first hash that hasn't come yet, and the last one of this share.
    next: Hash,
    end: Hash,
    is_taken: bool,
    is_done: bool,
    /// Accounts with many slots, which come in more than one answer: the first slot that
    /// hasn't come yet. If the state changes meanwhile, only the rest has to come.
    large: BTreeMap<Hash, Hash>,
}

#[derive(Default)]
struct Spare {
    nodes: BTreeMap<Hash, Vec<u8>>,
    size: usize,
}

/// How well another node gives parts of states.
struct Pace {
    /// How many bytes its next answer may have.
    size: usize,
    /// How many requests it has.
    asked: usize,
    /// About how many microseconds it needs for a KiB. Zero if nobody knows.
    cost: u64,
}

impl Pace {
    fn new() -> Pace {
        Pace {
            size: FIRST_SIZE,
            asked: 0,
            cost: 0,
        }
    }

    /// Notes how long an answer with so many bytes has taken. `ahead` is how many requests the
    /// node had then, with this one.
    fn note(&mut self, size: usize, time: Duration, ahead: u64) {
        if size >= LEAST_SHOWN || self.cost == 0 {
            let size = std::cmp::max(size, LEAST_SHOWN) as u64 >> 10;
            let cost = time.as_micros() as u64 / (ahead * size) + 1;
            self.cost = if self.cost == 0 {
                cost
            } else {
                (3 * self.cost + cost) / 4
            };
        }
        if (time.as_millis() as u64) < FAST {
            self.size = std::cmp::min(2 * self.size, MOST_SIZE);
        }
    }

    /// Notes that a node has given nothing, or only a little of what it has. There can be any
    /// number of those.
    fn slow_down(&mut self) {
        self.size = std::cmp::max(self.size / 2, FIRST_SIZE);
        self.cost = (2 * self.cost).clamp(FAIL_COST, MOST_COST);
    }
}

/// Whether an answer that leaves something out has so few bytes that a node which only gives
/// such ones would hold everything up. Others go on until it has about `most`.
fn is_stingy(size: usize, most: u64) -> bool {
    (size as u64) < most / 4
}

struct Task<'a> {
    network: &'a Network,
    shared: &'a Shared,
    pivot: Mutex<Pivot>,
    shares: Mutex<Vec<Share>>,
    spare: Mutex<Spare>,
    /// Nodes that didn't have the state, and when they said so.
    resting: Mutex<BTreeMap<PublicKey, Instant>>,
    paces: Mutex<BTreeMap<PublicKey, Pace>>,
    /// When something right came last.
    last: Mutex<Instant>,
    is_over: AtomicBool,
    accounts: AtomicUsize,
    slots: AtomicUsize,
    healed: AtomicUsize,
}

/// Some slots of an account.
struct Slots {
    checked: Checked,
    /// The first hash after them.
    next: Hash,
}

/// The size of a share's place in the note that comes with what is made safe.
const PLACE_SIZE: usize = 33;

/// All accounts in shares, from where a note says that they are.
fn shares_from(note: &[u8]) -> Vec<Share> {
    let mut shares = Vec::with_capacity(SHARES);
    for i in 0..SHARES {
        let (mut next, mut end) = ([0; 32], [0xff; 32]);
        next[0] = (i as u8) << 4;
        end[0] = (i as u8) << 4 | 0xf;
        let mut is_done = false;
        if note.len() == SHARES * PLACE_SIZE {
            let place = &note[i * PLACE_SIZE..(i + 1) * PLACE_SIZE];
            // If a note is wrong, what it leaves out still comes at the end.
            if place[1] >> 4 == i as u8 {
                next.copy_from_slice(&place[1..]);
                is_done = place[0] != 0;
            }
        }
        shares.push(Share {
            next,
            end,
            is_taken: false,
            is_done,
            large: BTreeMap::new(),
        });
    }
    shares
}

/// Waits until a file is on the disk, so that less is left for whoever holds the node.
/// If this doesn't work, nobody else finds that out: the system says it only once.
pub fn sync_file(path: &str) -> Result<(), String> {
    let result = std::fs::File::open(path).and_then(|file| file.sync_all());
    result.map_err(|error| format!("{path}: {error}"))
}

/// The hash after this one, or the last one.
fn after(hash: &Hash) -> Hash {
    let mut out = *hash;
    for byte in out.iter_mut().rev() {
        if *byte != 0xff {
            *byte += 1;
            return out;
        }
        *byte = 0;
    }
    [0xff; 32]
}

/// Gets the state after a block that is 64 before the last of these, and puts it on the
/// disk. If there are newer blocks meanwhile, their headers come to the others. Returns
/// the place of the block's header, or nothing if it has to start again.
pub fn get_state(network: &Network, shared: &Shared, headers: &mut Vec<Wanted>) -> Option<usize> {
    let pivot = Pivot::of(headers);
    tell(&[format!(
        "gets the state after block {} from other nodes",
        headers[pivot.place].header.number
    )]);
    let shares = shares_from(shared.node().progress());
    let task = Task::new(network, shared, pivot, shares);
    let percent = task.percent();
    if percent > 0 {
        tell(&[format!("{percent} % of the accounts are here already")]);
    }
    let mut done = None;
    thread::scope(|scope| {
        scope.spawn(|| task.watch(headers));
        let mut workers = Vec::with_capacity(WORKERS);
        for _ in 0..WORKERS {
            workers.push(scope.spawn(|| task.work()));
        }
        for worker in workers {
            if worker.join().is_err() {
                std::process::exit(1);
            }
        }
        task.save();
        done = task.finish();
        task.is_over.store(true, Ordering::SeqCst);
    });
    let pivot = done?;
    // Another chain may have taken the place of the one with that block just now.
    let header = &headers.get(pivot.place)?.header;
    if header.hash != pivot.hash {
        return None;
    }
    tell(&[format!(
        "has the state after block {}: {}",
        header.number,
        task.progress()
    )]);
    Some(pivot.place)
}

/// A known head with no replayable ancestor needs only its missing
/// trie paths. No initial-sync ranges, header downloads or pivot moves.
pub fn recover(network: &Network, shared: &Shared, mut repair: Recovery) -> Result<(), String> {
    let root = repair.root();
    let pivot = Pivot {
        place: 0,
        hash: repair.block(),
        root,
    };
    let task = Task::new(network, shared, pivot, Vec::new());
    let healer = Mutex::new(Healer::new(Part::Accounts, root));
    task.heal_some(&healer, &root, Some(&mut repair));
    let complete = !task.is_over() && lock(&healer).is_done();
    let flushed = if complete {
        repair.flush().and_then(|path| sync_file(&path))
    } else {
        Ok(())
    };
    // Even a failed flush must give the private disk back.
    let installed = shared
        .node_after_others()
        .end_recovery(repair, complete && flushed.is_ok())?;
    flushed?;
    if installed {
        tell(&[format!(
            "recovered the state of the selected block from {} parts",
            task.healed.load(Ordering::SeqCst)
        )]);
    }
    Ok(())
}

impl<'a> Task<'a> {
    fn new(network: &'a Network, shared: &'a Shared, pivot: Pivot, shares: Vec<Share>) -> Self {
        Self {
            network,
            shared,
            pivot: Mutex::new(pivot),
            shares: Mutex::new(shares),
            spare: Mutex::new(Spare::default()),
            resting: Mutex::new(BTreeMap::new()),
            paces: Mutex::new(BTreeMap::new()),
            last: Mutex::new(Instant::now()),
            is_over: AtomicBool::new(false),
            accounts: AtomicUsize::new(0),
            slots: AtomicUsize::new(0),
            healed: AtomicUsize::new(0),
        }
    }

    fn pivot(&self) -> Pivot {
        lock(&self.pivot).clone()
    }

    fn is_over(&self) -> bool {
        self.is_over.load(Ordering::SeqCst)
    }

    /// Whether the state with this root is still the wanted one.
    fn wants(&self, root: &Hash) -> bool {
        !self.is_over() && lock(&self.pivot).root == *root
    }

    fn fail(&self, problem: &str) {
        if !self.is_over.swap(true, Ordering::SeqCst) {
            tell(&[format!("the state can't come: {problem}")]);
        }
    }

    /// How much of all accounts is here, in percent.
    fn percent(&self) -> usize {
        let mut done = 0;
        for share in lock(&self.shares).iter() {
            // The hashes are spread evenly, and the second digit on says how far it is.
            done += if share.is_done {
                256
            } else {
                (share.next[0] as usize & 0xf) << 4 | share.next[1] as usize >> 4
            };
        }
        done * 100 / (256 * SHARES)
    }

    fn progress(&self) -> String {
        format!(
            "{} % of the accounts ({}), {} slots and {} other nodes of tries have come",
            self.percent(),
            self.accounts.load(Ordering::SeqCst),
            self.slots.load(Ordering::SeqCst),
            self.healed.load(Ordering::SeqCst)
        )
    }

    // Which state.

    /// Follows the newest block until the state is here.
    fn watch(&self, headers: &mut Vec<Wanted>) {
        let mut looked = Instant::now();
        let mut told = Instant::now();
        let mut saved = Instant::now();
        while !self.is_over() {
            pause(50);
            let waiting = self.shared.node_after_others().waiting_parts();
            if waiting >= MOST_WAITING || saved.elapsed().as_secs() >= SAVE_TIME {
                self.save();
                saved = Instant::now();
            }
            if told.elapsed().as_secs() >= 8 {
                told = Instant::now();
                tell(&[self.progress()]);
            }
            if lock(&self.last).elapsed().as_secs() >= MOST_IDLE {
                self.fail("no other node has had anything new for 5 minutes");
            }
            if looked.elapsed().as_secs() >= 1 {
                self.look(headers);
                looked = Instant::now();
            }
        }
    }

    /// Gets the headers of newer blocks, and takes a newer state if it is time.
    fn look(&self, headers: &mut Vec<Wanted>) {
        let target = {
            let node = self.shared.node();
            if !node.is_behind {
                return;
            }
            node.target
        };
        if headers.iter().rev().any(|one| one.header.hash == target) {
            return;
        }
        let new =
            self.network
                .headers_before(self.shared, &target, headers, usize::MAX, &mut Vec::new());
        let new = match new {
            Some(new) => new,
            None => return,
        };
        let first = headers[0].header.number;
        let place = match new.first() {
            Some(one) => one.header.number.saturating_sub(first) as usize,
            None => return,
        };
        // With fewer, everything starts again when this is over.
        headers.truncate(place);
        headers.extend(new);
        let mut pivot = lock(&self.pivot);
        let is_there = headers
            .get(pivot.place)
            .is_some_and(|one| one.header.hash == pivot.hash);
        if headers.len() <= DISTANCE {
            drop(pivot);
            self.fail("the chain has changed");
        } else if !is_there || headers.len() - 1 > pivot.place + MOST_DISTANCE {
            *pivot = Pivot::of(headers);
            lock(&self.resting).clear();
            tell(&[format!(
                "goes on with the state after block {}",
                headers[pivot.place].header.number
            )]);
        }
    }

    // Asking.

    /// The node that would probably answer first, and how many bytes the answer may have. The
    /// next step has to be `ask`. If nobody can be asked now, this waits a little.
    fn choose(&self) -> Option<(Arc<Peer>, u64)> {
        let able = {
            let mut resting = lock(&self.resting);
            resting.retain(|_, since| since.elapsed().as_secs() < REST);
            self.network
                .peers_for_states(|key| !resting.contains_key(key))
        };
        let mut best: Option<(u64, Arc<Peer>)> = None;
        let mut paces = lock(&self.paces);
        for peer in able {
            let (asked, cost) = paces
                .get(&peer.key)
                .map_or((0, 0), |pace| (pace.asked, pace.cost));
            // A new one has to show first how fast it is, and the worst ones that they are
            // better by now.
            let is_tried = cost == 0 || cost == MOST_COST;
            if asked >= MOST_ASKED || (is_tried && asked > 0) {
                continue;
            }
            let time = (asked as u64 + 1) * cost;
            if best.as_ref().is_none_or(|(least, _)| time < *least) {
                best = Some((time, peer));
            }
        }
        if let Some((_, peer)) = best {
            let pace = paces.entry(peer.key).or_insert(Pace::new());
            pace.asked += 1;
            return Some((peer, pace.size as u64));
        }
        drop(paces);
        pause(10);
        None
    }

    /// Asks the node that `choose` has given.
    fn ask(
        &self,
        peer: &Arc<Peer>,
        kind: u64,
        payload: impl Fn(u64) -> Vec<u8>,
    ) -> Option<Vec<u8>> {
        // Those that came before this one take some of the time.
        let ahead = match lock(&self.paces).get(&peer.key) {
            Some(pace) => std::cmp::max(pace.asked, 1) as u64,
            None => 1,
        };
        let start = Instant::now();
        let answer = peer.ask(self.network, kind, payload);
        let time = start.elapsed();
        let mut paces = lock(&self.paces);
        let pace = paces.get_mut(&peer.key)?;
        pace.asked -= 1;
        match answer {
            Some(answer) if answer.len() <= TOO_LARGE => {
                pace.note(answer.len(), time, ahead);
                Some(answer)
            }
            _ => {
                pace.slow_down();
                drop(paces);
                peer.blame();
                None
            }
        }
    }

    /// Asks one of the others.
    fn ask_one(&self, kind: u64, payload: impl Fn(u64) -> Vec<u8>) -> Option<(Arc<Peer>, Vec<u8>)> {
        let (peer, _) = self.choose()?;
        let answer = self.ask(&peer, kind, payload)?;
        Some((peer, answer))
    }

    /// Notes that an answer was right and had something. If it was stingy, others are asked
    /// first from now on.
    fn praise(&self, peer: &Peer, is_stingy: bool) {
        peer.praise();
        *lock(&self.last) = Instant::now();
        if is_stingy {
            if let Some(pace) = lock(&self.paces).get_mut(&peer.key) {
                pace.slow_down();
            }
        }
    }

    /// Notes that a node doesn't have the state with this root. It may well have the one
    /// that has taken its place.
    fn let_rest(&self, peer: &Peer, root: &Hash) {
        if self.wants(root) {
            lock(&self.resting).insert(peer.key, Instant::now());
        }
    }

    /// Makes all that has come safe from a crash.
    fn save(&self) {
        if self.is_over() {
            return;
        }
        // All before these places is here already.
        let mut note = Vec::with_capacity(SHARES * PLACE_SIZE);
        for share in lock(&self.shares).iter() {
            note.push(share.is_done as u8);
            note.extend_from_slice(&share.next);
        }
        let path = self.shared.node_after_others().end_parts();
        let result = path.and_then(|path| {
            sync_file(&path)?;
            self.shared.node_after_others().save_parts(&note)
        });
        if let Err(problem) = result {
            self.fail(&problem);
        }
    }

    /// Puts complete parts on the disk.
    fn put(&self, nodes: &Parts, codes: &Parts) -> Option<()> {
        match self.shared.node_after_others().add_parts(nodes, codes) {
            Ok(()) => Some(()),
            Err(problem) => {
                self.fail(&problem);
                None
            }
        }
    }

    /// Keeps nodes that lack something.
    fn keep(&self, nodes: Parts) {
        let mut spare = lock(&self.spare);
        for (hash, raw) in nodes {
            let size = hash.len() + raw.len();
            if spare.size + size > MOST_SPARE {
                // They can come again at the end.
                *spare = Spare::default();
            }
            if spare.nodes.insert(hash, raw).is_none() {
                spare.size += size;
            }
        }
    }

    // Ranges.

    /// Gets one range of accounts after another, until none is left.
    fn work(&self) {
        while !self.is_over() {
            let mut taken = None;
            let mut is_done = true;
            for (i, share) in lock(&self.shares).iter_mut().enumerate() {
                is_done &= share.is_done;
                if !share.is_done && !share.is_taken && taken.is_none() {
                    share.is_taken = true;
                    taken = Some((i, share.next, share.end));
                }
            }
            if is_done {
                return;
            }
            let (i, start, end) = match taken {
                Some(taken) => taken,
                None => {
                    pause(20);
                    continue;
                }
            };
            let next = self.get_accounts(i, &start, &end);
            let mut shares = lock(&self.shares);
            let share = &mut shares[i];
            share.is_taken = false;
            if let Some(next) = next {
                share.large.clear();
                match next {
                    Some(next) => share.next = next,
                    None => share.is_done = true,
                }
            }
        }
    }

    /// Gets accounts from `start` on, with all that belongs to them. Returns where the
    /// next ones start, if there are more up to `end`. Returns nothing if this has to be
    /// done again.
    fn get_accounts(&self, share: usize, start: &Hash, end: &Hash) -> Option<Option<Hash>> {
        let root = self.pivot().root;
        let (peer, most) = self.choose()?;
        let request = AccountRequest {
            root,
            start: *start,
            end: *end,
            most,
        };
        let answer = self.ask(&peer, snap::GET_ACCOUNTS, |id| request.encode(id))?;
        let (entries, checked) = match read_accounts(&request, &answer) {
            Answer::Right(found) => found,
            Answer::Nothing => {
                self.let_rest(&peer, &root);
                return None;
            }
            Answer::Wrong => {
                peer.blame();
                return None;
            }
        };
        let last = entries.last().map(|(key, _)| hash_of(key));
        let has_more = checked.has_more && last.is_some_and(|last| last < *end);
        let mut size = 0;
        for (key, account) in &entries {
            size += key.len() + account.len();
        }
        self.praise(&peer, has_more && is_stingy(size, most));
        let lacking = self.shared.node_after_others().lacking(&entries);
        let lacking = match lacking {
            Ok(lacking) => lacking,
            Err(problem) => {
                self.fail(&problem);
                return None;
            }
        };
        self.get_codes(&root, lacking.codes)?;
        self.get_storages(share, &root, &lacking.storages)?;
        self.put(&checked.whole, &Vec::new())?;
        self.keep(checked.partial);
        self.accounts.fetch_add(entries.len(), Ordering::SeqCst);
        match last {
            Some(last) if has_more => Some(Some(after(&last))),
            _ => Some(None),
        }
    }

    fn get_codes(&self, root: &Hash, hashes: Vec<Hash>) -> Option<()> {
        let mut left: BTreeSet<Hash> = hashes.into_iter().collect();
        while !left.is_empty() {
            if !self.wants(root) {
                return None;
            }
            let mut some = Vec::with_capacity(CODES_AT_ONCE);
            for hash in left.iter().take(CODES_AT_ONCE) {
                some.push(*hash);
            }
            let found = self.ask_for_codes(root, &some, &mut left)?;
            self.put(&Vec::new(), &found)?;
        }
        Some(())
    }

    /// Asks for codes. Returns those that have come, which are then no longer in `left`,
    /// or nothing if the sync is over.
    fn ask_for_codes(
        &self,
        root: &Hash,
        hashes: &[Hash],
        left: &mut BTreeSet<Hash>,
    ) -> Option<Parts> {
        let mut found = Vec::new();
        let asked = self.choose().and_then(|(peer, most)| {
            let ask = |id| snap::ask_by_hash(id, hashes, most);
            let answer = self.ask(&peer, snap::GET_CODES, ask)?;
            Some((peer, answer, most))
        });
        let (peer, answer, most) = match asked {
            Some(asked) => asked,
            None => return if self.is_over() { None } else { Some(found) },
        };
        let codes = match snap::read_answer_strings(&answer) {
            Ok(codes) => codes,
            Err(_) => {
                peer.blame();
                return Some(found);
            }
        };
        let is_empty = codes.is_empty();
        let (mut is_right, mut size) = (true, 0);
        for code in codes {
            let hash = keccak256(&code);
            size += code.len();
            if left.remove(&hash) {
                found.push((hash, code));
            } else {
                is_right = false;
            }
        }
        if !is_right {
            peer.blame();
        } else if is_empty {
            self.let_rest(&peer, root);
        } else {
            let is_cut = found.len() < hashes.len();
            self.praise(&peer, is_cut && is_stingy(size, most));
        }
        Some(found)
    }

    /// Gets all slots of these accounts, each of which has the root of its storage with it.
    fn get_storages(&self, share: usize, root: &Hash, storages: &[(Hash, Hash)]) -> Option<()> {
        let begun = lock(&self.shares)[share].large.clone();
        let mut small = Vec::with_capacity(storages.len());
        for one in storages {
            match begun.get(&one.0) {
                Some(next) => self.get_large(share, root, one, *next)?,
                None => small.push(*one),
            }
        }
        let mut at = 0;
        while at < small.len() {
            if !self.wants(root) {
                return None;
            }
            let end = std::cmp::min(at + STORAGES_AT_ONCE, small.len());
            let all = match self.ask_for_slots(root, &small[at..end], &[0; 32]) {
                Some(all) => all,
                None => continue,
            };
            for slots in all {
                let one = small[at];
                at += 1;
                self.put(&slots.checked.whole, &Vec::new())?;
                self.keep(slots.checked.partial);
                // This can only be the last one.
                if slots.checked.has_more {
                    lock(&self.shares)[share].large.insert(one.0, slots.next);
                    self.get_large(share, root, &one, slots.next)?;
                }
            }
        }
        Some(())
    }

    /// Gets the slots of one account from `next` on, and then what is missing between all
    /// that have come.
    fn get_large(
        &self,
        share: usize,
        root: &Hash,
        account: &(Hash, Hash),
        mut next: Hash,
    ) -> Option<()> {
        let mut has_more = true;
        while has_more {
            if !self.wants(root) {
                return None;
            }
            let all = match self.ask_for_slots(root, &[*account], &next) {
                Some(all) => all,
                None => continue,
            };
            for slots in all {
                self.put(&slots.checked.whole, &Vec::new())?;
                self.keep(slots.checked.partial);
                has_more = slots.checked.has_more;
                next = if has_more { slots.next } else { [0xff; 32] };
                lock(&self.shares)[share].large.insert(account.0, next);
            }
        }
        self.heal(Part::Storage(account.0), &account.1, root, 1)
    }

    /// Asks for slots, the first account's from `start` on. Returns those of at least one
    /// account if they are right.
    fn ask_for_slots(
        &self,
        root: &Hash,
        accounts: &[(Hash, Hash)],
        start: &Hash,
    ) -> Option<Vec<Slots>> {
        let mut hashes = Vec::with_capacity(accounts.len());
        for (account, _) in accounts {
            hashes.push(*account);
        }
        let (peer, most) = self.choose()?;
        let request = SlotRequest {
            root: *root,
            accounts: hashes,
            start: *start,
            end: [0xff; 32],
            most,
        };
        let answer = self.ask(&peer, snap::GET_SLOTS, |id| request.encode(id))?;
        match read_slots(accounts, start, &answer) {
            Answer::Right((all, count, size)) => {
                let is_cut = all.len() < accounts.len()
                    || all.last().is_some_and(|slots| slots.checked.has_more);
                self.praise(&peer, is_cut && is_stingy(size, most));
                self.slots.fetch_add(count, Ordering::SeqCst);
                Some(all)
            }
            Answer::Nothing => {
                self.let_rest(&peer, root);
                None
            }
            Answer::Wrong => {
                peer.blame();
                None
            }
        }
    }

    // What is missing between the ranges.

    /// Gets what is missing for the whole state. Returns the block whose state it is.
    fn finish(&self) -> Option<Pivot> {
        while !self.is_over() {
            let pivot = self.pivot();
            if self
                .heal(Part::Accounts, &pivot.root, &pivot.root, ASKERS)
                .is_some()
            {
                return Some(pivot);
            }
        }
        None
    }

    /// Gets all that isn't here below the root of a trie in the state with the root `root`,
    /// with so many threads.
    fn heal(&self, part: Part, top: &Hash, root: &Hash, threads: usize) -> Option<()> {
        let healer = Mutex::new(Healer::new(part, *top));
        if threads == 1 {
            self.heal_some(&healer, root, None);
        } else {
            thread::scope(|scope| {
                for _ in 0..threads {
                    scope.spawn(|| self.heal_some(&healer, root, None));
                }
            });
        }
        let mut healer = lock(&healer);
        if healer.is_done() {
            Some(())
        } else {
            self.keep(healer.rest());
            None
        }
    }

    /// Takes part in that until it is done, or nobody wants this state any more.
    fn heal_some(&self, shared: &Mutex<Healer>, root: &Hash, mut repair: Option<&mut Recovery>) {
        while self.wants(root) {
            if let Some(state) = &repair {
                let selected = self.shared.node().missing_head();
                if selected != Some(state.block())
                    || lock(&self.last).elapsed().as_secs() >= MOST_IDLE
                    || self.network.peers_for_states(|_| true).is_empty()
                {
                    return;
                }
            }
            let batch = {
                let mut healer = lock(shared);
                if healer.is_done() {
                    return;
                }
                healer.take(NODES_AT_ONCE)
            };
            if batch.is_empty() {
                // What the others get may lead to more.
                pause(5);
                continue;
            }
            // Looking on the disk takes long, and others can do it at the same time.
            let found = match &repair {
                Some(state) => state.has(&batch),
                None => self.local_parts(&batch),
            };
            let found = match found {
                Ok(found) => found,
                Err(problem) => return self.fail(&problem),
            };
            let mut wanted: BTreeMap<Hash, Missing> = BTreeMap::new();
            let mut healer = lock(shared);
            for (one, is_here) in batch.into_iter().zip(found) {
                if is_here {
                    healer.has(&one);
                    continue;
                }
                let spare = lock(&self.spare).nodes.get(&one.hash).cloned();
                if let Some(raw) = spare {
                    self.add(&mut healer, one, raw);
                } else if wanted.contains_key(&one.hash) {
                    healer.give_back(one);
                } else {
                    wanted.insert(one.hash, one);
                }
            }
            drop(healer);
            let mut answers = Vec::new();
            if !wanted.is_empty() {
                answers = self.ask_for_nodes(&wanted, root);
            }
            let mut healer = lock(shared);
            for (peer, answer, asked) in answers {
                let empty = self.take(&mut healer, &mut wanted, root, &peer, &answer, asked);
                if let (true, Some(state)) = (empty, &repair) {
                    // The dialer also needs to know that this connected
                    // peer cannot currently cover the selected head.
                    peer.lacks_state(state.block(), Duration::from_secs(REST));
                }
            }
            for (_, one) in wanted {
                healer.give_back(one);
            }
            // They have to come to the disk in the order in which they are complete.
            let (nodes, codes) = healer.complete();
            if let Some(state) = &mut repair {
                if let Err(problem) = state.put(&nodes, &codes) {
                    return self.fail(&problem);
                }
            } else {
                self.put(&nodes, &codes);
            }
        }
    }

    fn local_parts(&self, batch: &[Missing]) -> Result<Vec<bool>, String> {
        let view = self.shared.node_after_others().view()?;
        let mut found = has_all(&view, batch)?;
        self.shared
            .node_after_others()
            .add_fresh(batch, &mut found)?;
        Ok(found)
    }

    fn add(&self, healer: &mut Healer, one: Missing, raw: Vec<u8>) {
        if let Err(error) = healer.add(one, raw) {
            // The hash was right, so this is what the block stands for.
            self.fail(&format!("it has a node that can't be: {error:?}"));
        }
    }

    /// Asks for nodes by the ways to them, and for codes. Returns each answer with how many of
    /// them were asked for.
    fn ask_for_nodes(
        &self,
        wanted: &BTreeMap<Hash, Missing>,
        root: &Hash,
    ) -> Vec<(Arc<Peer>, Vec<u8>, usize)> {
        let mut answers = Vec::new();
        let mut groups = Vec::new();
        let mut storages: BTreeMap<Hash, Vec<Vec<u8>>> = BTreeMap::new();
        let mut codes = Vec::new();
        for one in wanted.values() {
            match one.part {
                Part::Accounts => groups.push(vec![write_path(&one.path)]),
                Part::Storage(account) => {
                    let group = storages.entry(account).or_default();
                    if group.is_empty() {
                        group.push(account.to_vec());
                    }
                    group.push(write_path(&one.path));
                }
                Part::Code => codes.push(one.hash),
            }
        }
        for (_, group) in storages {
            groups.push(group);
        }
        let count = wanted.len() - codes.len();
        if !groups.is_empty() {
            let request = NodeRequest {
                root: *root,
                groups,
                most: MOST_SIZE as u64,
            };
            if let Some((peer, answer)) = self.ask_one(snap::GET_NODES, |id| request.encode(id)) {
                answers.push((peer, answer, count));
            }
        }
        if !codes.is_empty() {
            codes.truncate(CODES_AT_ONCE);
            let most = MOST_SIZE as u64;
            let ask = |id| snap::ask_by_hash(id, &codes, most);
            if let Some((peer, answer)) = self.ask_one(snap::GET_CODES, ask) {
                answers.push((peer, answer, codes.len()));
            }
        }
        answers
    }

    /// Takes what is wanted out of an answer to a request for so many nodes or codes.
    /// Returns true for a well-formed reply with no pieces.
    fn take(
        &self,
        healer: &mut Healer,
        wanted: &mut BTreeMap<Hash, Missing>,
        root: &Hash,
        peer: &Peer,
        answer: &[u8],
        asked: usize,
    ) -> bool {
        let pieces = snap::read_answer_strings(answer).unwrap_or(vec![vec![0]]);
        let (mut count, mut size, mut is_right) = (0, 0, true);
        for raw in pieces {
            // It says that it doesn't have this one.
            if raw.is_empty() {
                continue;
            }
            size += raw.len();
            match wanted.remove(&keccak256(&raw)) {
                Some(one) => {
                    self.add(healer, one, raw);
                    count += 1;
                }
                None => is_right = false,
            }
        }
        self.healed.fetch_add(count, Ordering::SeqCst);
        if !is_right {
            peer.blame();
        } else if count == 0 {
            self.let_rest(peer, root);
            return true;
        } else {
            // It may lack some of them.
            let is_cut = count < asked / 4;
            self.praise(peer, is_cut && is_stingy(size, MOST_SIZE as u64));
        }
        false
    }
}

// Reading answers.

enum Answer<T> {
    Right(T),
    /// The other node doesn't have the state.
    Nothing,
    Wrong,
}

/// The entries of a trie.
type Pairs = Vec<(Vec<u8>, Vec<u8>)>;

fn hash_of(key: &[u8]) -> Hash {
    key.try_into().unwrap_or([0xff; 32])
}

/// The accounts in an answer, as they are in the trie, if they are right.
fn read_accounts(request: &AccountRequest, answer: &[u8]) -> Answer<(Pairs, Checked)> {
    let (accounts, proof) = match snap::read_accounts(answer) {
        Ok(found) => found,
        Err(_) => return Answer::Wrong,
    };
    if accounts.is_empty() && proof.is_empty() {
        return Answer::Nothing;
    }
    let mut entries = Vec::with_capacity(accounts.len());
    for (hash, account) in accounts {
        match node::whole(&account) {
            Ok(account) => entries.push((hash.to_vec(), account)),
            Err(_) => return Answer::Wrong,
        }
    }
    match check_range(&request.root, &request.start, &entries, &proof) {
        Ok(checked) => Answer::Right((entries, checked)),
        Err(_) => Answer::Wrong,
    }
}

/// The slots in an answer, how many there are and how many bytes they have, if they are
/// right: those of the first of these accounts, which come with their storage roots.
fn read_slots(
    accounts: &[(Hash, Hash)],
    start: &Hash,
    answer: &[u8],
) -> Answer<(Vec<Slots>, usize, usize)> {
    let (mut all, proof) = match snap::read_slots(answer) {
        Ok(found) => found,
        Err(_) => return Answer::Wrong,
    };
    if all.is_empty() {
        if proof.is_empty() {
            return Answer::Nothing;
        }
        // Nothing comes after the start.
        all.push(Entries::new());
    }
    if all.len() > accounts.len() {
        return Answer::Wrong;
    }
    let last = all.len() - 1;
    let mut out = Vec::with_capacity(all.len());
    let (mut count, mut size) = (0, 0);
    for (i, slots) in all.into_iter().enumerate() {
        // Only the last one has a proof, if some of its slots are missing.
        let proof = if i == last { &proof[..] } else { &[] };
        let start = if i == 0 { *start } else { [0; 32] };
        let mut entries: Pairs = Vec::with_capacity(slots.len());
        for (hash, value) in slots {
            size += hash.len() + value.len();
            entries.push((hash.to_vec(), value));
        }
        count += entries.len();
        let next = entries
            .last()
            .map_or([0xff; 32], |(key, _)| after(&hash_of(key)));
        match check_range(&accounts[i].1, &start, &entries, proof) {
            Ok(checked) => out.push(Slots { checked, next }),
            Err(_) => return Answer::Wrong,
        }
    }
    Answer::Right((out, count, size))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Numbers that look random, and are the same each time.
    struct Changes(u64);

    impl Changes {
        fn below(&mut self, limit: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 16) as usize % limit
        }

        /// Leaves something out of a list, says it twice, or exchanges two things.
        fn change<T: Clone>(&mut self, list: &mut Vec<T>) {
            if list.is_empty() {
                return;
            }
            let (one, other) = (self.below(list.len()), self.below(list.len()));
            match self.below(4) {
                0 => {
                    list.remove(one);
                }
                1 => list.insert(one, list[other].clone()),
                2 => list.swap(one, other),
                _ => list.truncate(one),
            }
        }
    }

    /// Whatever somebody makes of an answer, only one that has all entries of a range is right.
    #[test]
    fn no_lie_is_right() {
        let mut changes = Changes(0x1234_5678_9abc_def1);
        let mut nodes = trie::Nodes::new();
        let mut all: BTreeMap<Hash, Vec<u8>> = BTreeMap::new();
        for number in 0..80u64 {
            let mut key = keccak256(&number.to_be_bytes());
            if number % 4 > 0 {
                // Some have the same start.
                key[..number as usize % 7].fill(0x11);
            }
            all.insert(key, vec![number as u8 % 100 + 1; number as usize % 40 + 1]);
        }
        let mut entries = Vec::new();
        for (key, value) in &all {
            entries.push((key.to_vec(), value.clone()));
        }
        let root = nodes.update(&trie::EMPTY_ROOT, entries).unwrap();
        let sorted: Vec<(Hash, Vec<u8>)> = all.into_iter().collect();
        let accounts = [([7; 32], root)];

        let (mut right, mut wrong) = (0, 0);
        for round in 0..10_000 {
            let first = changes.below(sorted.len());
            let last = first + changes.below(sorted.len() - first);
            let mut start = sorted[first].0;
            if first > 0 && round % 3 == 0 {
                // It can lie between two of them.
                start = after(&sorted[first - 1].0);
            }
            let mut sent = sorted[first..=last].to_vec();
            let mut proof = nodes.proof(&root, &start).unwrap();
            proof.extend(nodes.proof(&root, &sorted[last].0).unwrap());
            for _ in 0..changes.below(3) {
                match changes.below(8) {
                    0..=2 => changes.change(&mut sent),
                    3 | 4 => changes.change(&mut proof),
                    5 => {
                        let other = changes.below(sorted.len());
                        proof.extend(nodes.proof(&root, &sorted[other].0).unwrap());
                    }
                    6 if !sent.is_empty() => {
                        let one = changes.below(sent.len());
                        let bit = 1 << changes.below(8);
                        match changes.below(2) {
                            0 => sent[one].0[changes.below(32)] ^= bit,
                            _ => sent[one].1[0] ^= bit,
                        }
                    }
                    _ => start[changes.below(32)] ^= 1 << changes.below(8),
                }
            }
            let mut answer = snap::answer_slots(1, &[sent], &proof);
            if round % 5 == 0 {
                let at = changes.below(answer.len());
                answer[at] ^= 1 << changes.below(8);
            }
            let Answer::Right((slots, count, _)) = read_slots(&accounts, &start, &answer) else {
                wrong += 1;
                continue;
            };
            right += 1;
            let (sent, _) = snap::read_slots(&answer).unwrap();
            let sent = sent.into_iter().next().unwrap_or_default();
            let begin = sorted.partition_point(|(key, _)| *key < start);
            assert_eq!(count, sent.len());
            assert!(sent == sorted[begin..begin + count]);
            // It also has to be known whether there are more.
            let has_more = begin + count < sorted.len();
            assert_eq!(slots[0].checked.has_more, has_more);
            for (hash, raw) in &slots[0].checked.whole {
                assert_eq!(keccak256(raw), *hash);
            }
        }
        assert!(right > 1_000 && wrong > 1_000, "{right} {wrong}");
    }

    /// A node can fail for as long as a sync takes, and leave and come again between.
    #[test]
    fn any_number_of_failures() {
        let mut pace = Pace::new();
        for _ in 0..200 {
            pace.slow_down();
        }
        assert_eq!((pace.size, pace.cost), (FIRST_SIZE, MOST_COST));
        // It can still show that it has become better.
        for _ in 0..40 {
            pace.note(MOST_SIZE, Duration::from_millis(50), 1);
        }
        assert!(pace.cost < FAIL_COST);
        assert_eq!(pace.size, MOST_SIZE);
    }

    /// Whoever answers at once but only with crumbs isn't the best one to ask.
    #[test]
    fn crumbs_are_not_fast() {
        let (mut good, mut bad) = (Pace::new(), Pace::new());
        for _ in 0..3 {
            good.note(MOST_SIZE, Duration::from_millis(1000), 1);
            bad.note(4_000, Duration::from_millis(1), 1);
            assert!(is_stingy(100, bad.size as u64));
            bad.slow_down();
        }
        assert!(bad.cost > good.cost);
    }
}
