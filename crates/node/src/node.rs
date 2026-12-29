// The blocks that a node knows, and what it does with them.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::Thread;
use std::time::{Duration, Instant};

use chain::transaction_hash;
use chain::{Attributes, Built, Config, Error, Head, Header, Past, Receipt};
use chain::{BLOB_GAS, Choosing, Extras, Rehearsal, Rehearsed, Seen};
use chain::{CombinedProof, NO_BYTES};
use chain::{
    MAX_AGE, NO_OMMERS, Next, TimeLimits, Traces, counts, decode_block, has_enough_headers,
};
use disk::Disk;
use engine::{Forkchoice, Payload, Underway};
use evm::{
    Address, Brake, Filler, Flat, Fork, Hash, Keeping, State, Stop, Trace, TraceOptions, Unknown,
    Witness,
};
use hashes::{keccak256, sha256};
use rlp::Reader;
use threads::{Bell, Crew};
use trie::Reached;

use crate::blobs::{Sidecar, has_right_proofs, wants_cells};
use crate::blocks::{Blocks, Known};
use crate::combine::Combining;
use crate::events::{Event, Events, Filters};
use crate::metrics::Counts;
use crate::offer::Offer;
use crate::pages::Desk;
use crate::places::{Places, Unsorted};
use crate::pool::Pool;
use crate::quick::Quick;
use crate::simulate::BLOCK_TIME;
use crate::states::FlatPlace;
use crate::store::{Lines, Place, Ran, Record, Shelf, Store, Stored, Waiting, starts_of};
use crate::visit::{Found, Lent, Visit};

/// How many blocks before the newest always keep their states.
pub(crate) const KEPT_STATES: u64 = 256;
/// How many blocks a contract can ask about, and one more for a call in the
/// newest block itself.
/// From how many codes in memory on those that only questions have read don't stay.
const MOST_CODES: usize = 8192;
const KNOWN_HASHES: usize = 257;
/// How many nodes of tries may pile up before the old ones go.
const SPARE_NODES: usize = 1_000_000;
/// After so many blocks the state goes to the disk again.
const SAVE_EVERY: u64 = 64;
/// After so many blocks from the index, old ones leave the memory.
const DROP_EVERY: usize = 1024;
/// And again after so many seconds if that has failed, such as because the disk is full.
const SAVE_AGAIN: u64 = 10;
/// How much larger than one state the files for it may be at a start. A small network has a
/// small state, and copying that takes less than a second.
pub(crate) const SPARE_BYTES: u64 = 1 << 25;
/// How many bytes of blocks may wait for their parents.
const MOST_WAITING: usize = 512 << 20;
/// How many blocks may run again because the chain changes before them.
const MOST_AGAIN: usize = 2 * KEPT_STATES as usize;
const MOST_INVALID: usize = 4096;
/// For how many blocks the node remembers whether they have the listed transactions.
const MOST_LISTED: usize = 4096;
/// How large a list of transactions from this node can be.
const MOST_LISTED_BYTES: usize = 1 << 13;
/// How many invalid blocks are kept whole, to look at them.
const MOST_BAD_BLOCKS: usize = 10;
const MOST_JOBS: usize = 16;
/// How many seconds a question of a user may take.
const MOST_SECONDS: u64 = 5;
/// For how many milliseconds this node chooses transactions for a block of its own. The
/// consensus client waits for about a second.
const CHOOSING_TIME: u64 = 400;
/// The same once there is one to give. So a full block can be ready when its time comes.
const LONG_TIME: u64 = 2000;
/// How many milliseconds one of them may take, unless somebody says otherwise.
const EACH_TIME: u64 = 200;
/// How many transactions that took longer the node remembers.
const MOST_SLOW: usize = 4096;
/// After how many milliseconds there can be a better block with new transactions, and for how
/// many seconds.
const BUILD_EVERY: u128 = 500;
/// After how many milliseconds new transactions run on the state after the head, and how many of
/// the best ones do.
const TRY_EVERY: u128 = 500;
const MOST_TRIED: usize = 512;
/// How many full blocks have as much gas as those that run on one state.
const TRIED_BLOCKS: u64 = 2;
const MOST_BUILDING: u64 = 24;
/// From how many blocks that leave the chain the transactions go back to the
/// pool.
const MOST_RETURNED: u64 = 64;

const NO_BLOCK: Hash = [0; 32];

/// What became of a block.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Status {
    Valid,
    /// Its parent, or the state after that, isn't known.
    Waiting,
    Invalid {
        /// The newest valid block before it.
        last_valid: Hash,
        reason: String,
    },
    /// Something is wrong with this node.
    Failed(String),
}

/// What became of the consensus layer's choice of a head.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Choice {
    Taken,
    /// The head is older than the finalized block, so nothing has changed.
    Old,
    /// The head isn't known.
    Unknown,
    /// The head is or comes after an invalid block. This has the newest valid
    /// one before that.
    Invalid(Option<Hash>),
    /// The safe or finalized block isn't known or isn't before the head.
    Refused,
}

/// Another node that this one is connected to.
pub struct Neighbor {
    /// The name by which it could be called, if its port is the one of this connection.
    pub enode: String,
    /// What it calls itself.
    pub name: String,
    pub address: String,
    pub own_address: String,
    pub has_called: bool,
    /// The version of the `eth` messages.
    pub version: u64,
}

/// A block that the consensus layer has asked for.
pub(crate) struct Job {
    pub id: [u8; 8],
    pub parent: Hash,
    wanted: Attributes,
    /// The best block so far, and the blobs of its transactions.
    pub built: Option<(Built, Sidecar)>,
    /// The one proof for its signatures.
    pub combining: Combining,
    /// Whether the consensus layer has it. Then it stays the same.
    pub is_fetched: bool,
    pub(crate) since: Instant,
    pub(crate) proof_window: Duration,
    /// When somebody last began to make a better one, and how many transactions the pool
    /// had taken until then.
    begun: Option<(Instant, u64)>,
}

/// Makes a block without the node, so that others can use that meanwhile.
pub struct Builder {
    id: [u8; 8],
    config: Config,
    head: Head,
    wanted: Attributes,
    transactions: Vec<Vec<u8>>,
    /// How many milliseconds choosing may take, and how long one of them.
    time: u64,
    each: Duration,
}

/// How to choose the transactions of a block that has to be ready in time.
fn in_time(time: u64, each: Duration) -> Choosing {
    Choosing {
        time: Some(TimeLimits {
            end: Instant::now() + Duration::from_millis(time),
            each,
            urgent: Arc::new(AtomicUsize::new(0)),
        }),
        ..Choosing::most(u64::MAX)
    }
}

impl Builder {
    /// The result has to go to `Node::end_build`.
    pub fn run(&mut self) -> Result<Built, String> {
        let choosing = in_time(self.time, self.each);
        self.head
            .build(&self.config, &self.wanted, &self.transactions, choosing)
            .map_err(|error| format!("no block can be made: {error:?}"))
    }
}

/// Those transactions that wait and have run on the state after a block, so that a block with
/// them finds what they read in memory.
#[derive(Default)]
struct Tried {
    head: Hash,
    hashes: BTreeSet<Hash>,
    /// Those that run just now.
    under_way: Vec<Hash>,
    /// How much gas all of them have used.
    gas: u64,
    /// When some began to run last, and how many the pool had ever taken then.
    begun: Option<(Instant, u64)>,
    /// Not 0 if they have to stop.
    is_over: Arc<AtomicUsize>,
}

pub struct Node {
    pub config: Config,
    /// Whether users may make any block that they like.
    pub is_for_tests: bool,
    /// Runs the blocks. It has the states after many of them, and is at one.
    pub(crate) runner: Head,
    pub(crate) blocks: Blocks,
    /// Where the newest transactions are.
    pub(crate) places: Places,
    /// What users have asked for lately, and who helps to answer.
    desk: Arc<Desk>,
    quick: Arc<Quick>,
    pub first: Hash,
    pub head: Hash,
    pub safe: Hash,
    pub finalized: Hash,
    /// Invalid blocks, each with the newest valid one before it.
    invalid: BTreeMap<Hash, Hash>,
    /// For valid blocks, the hash of the transactions that the consensus layer has listed
    /// last, and whether all are there that could be.
    listed: BTreeMap<Hash, (Hash, bool)>,
    /// The last of those that were found invalid by running them, encoded.
    pub bad_blocks: VecDeque<Vec<u8>>,
    /// Blocks without a parent, by its hash.
    waiting: BTreeMap<Hash, Vec<Payload>>,
    waiting_size: usize,
    /// Those parents that have come since.
    ready: Vec<Hash>,
    /// Blocks to run again, since one needs the state after the first of these. The oldest
    /// is the last one here.
    again: Vec<Hash>,
    /// The last block that needed one of them when all were gone.
    lost: Hash,
    /// Whether the last choice of a head was one that isn't known.
    pub is_behind: bool,
    /// The last head that the consensus layer has chosen, also if it isn't known.
    pub target: Hash,
    /// All that it has chosen then, if that block was missing.
    postponed: Option<Forkchoice>,
    /// The name by which other nodes can call this one, if they can.
    pub enode: Option<String>,
    /// The same in the newer form, which this node has signed.
    pub record: Option<String>,
    /// The other nodes that this one is connected to.
    pub peers: Vec<Neighbor>,
    /// The names of nodes that a user wants it to call, if it can call any.
    pub to_call: Option<Vec<String>>,
    /// Transactions that other nodes haven't been told of.
    fresh: Vec<(u8, usize, Hash)>,
    /// The thread that tells other nodes of those, which may sleep until there are some.
    pub teller: Option<Thread>,
    pub events: Events,
    pub filters: Filters,
    /// How many requests of the consensus layer wait for this node. Questions of users
    /// stop for them.
    pub urgent: Arc<AtomicUsize>,
    /// How many of them are being answered. Questions that don't have the node stop for those.
    pub busy: Arc<AtomicUsize>,
    /// Codes that have been read for such questions since the last one.
    pub(crate) codes: Found,
    /// How long a question may take.
    pub patience: Duration,
    /// How long a transaction may take in a block of this node's own.
    pub each_time: Duration,
    /// Whether the last question has stopped for something more urgent. It can be asked
    /// again.
    pub has_stopped: bool,
    /// The highest number of a block that this node has been told of.
    pub highest: u64,
    pub counts: Counts,
    pool: Pool,
    pub(crate) jobs: Vec<Job>,
    /// From how many signatures on a block of this node's own gets one proof for them. Never,
    /// if this is nothing.
    pub combine_from: Option<usize>,
    pub(crate) preproof: Option<crate::combine::Staging>,
    pub(crate) timing: crate::combine::Timing,
    /// Which transactions of the pool have run on the state after the head already.
    tried: Tried,
    /// Whether somebody calls `start_build` all the time.
    pub has_builder: bool,
    /// Transactions that take too long for a block of this node's own.
    slow: BTreeSet<Hash>,
    pub(crate) store: Store,
    /// How many nodes the tries had when the old ones last went.
    pub(crate) kept_nodes: usize,
    /// The number of the block whose state is on disk.
    pub(crate) saved: u64,
    /// This block and those before it whose states are there too and may still be needed.
    pub(crate) saves: Vec<(u64, Hash)>,
    /// When the last try to save a state began, if it has failed.
    failed: Option<Instant>,
    is_saving: bool,
    /// Whether somebody ends a copy of the states, so that nothing may go to the old files.
    pub(crate) is_going_over: bool,
    /// Whether another thread saves the states, so that no block has to wait for the disk.
    pub saves_apart: bool,
    /// What has gone wrong without harm to a block.
    pub(crate) problems: Vec<String>,
    /// The last flat state that was opened or begun, until `problems` says why it is off.
    pub(crate) last_flat: Option<Arc<Flat>>,
    /// The blocks whose states go to new files just now, if any do.
    pub(crate) copied: Option<Vec<Hash>>,
    /// Whether a user wants that.
    pub(crate) wants_copy: bool,
    /// The number of the first block from which on all have receipts.
    pub(crate) receipts_from: u64,
    /// How far a state from other nodes had come when it was last made safe, as whoever
    /// gets it has put it.
    pub(crate) progress: Vec<u8>,
    pub(crate) flat_place: Option<FlatPlace>,
    /// Makes it, once somebody has time for that.
    pub(crate) filler: Option<Filler>,
}

pub(crate) fn fork_of(config: &Config, header: &Header) -> Result<Fork, String> {
    match config.rules_of(header.number, header.timestamp, &header.difficulty) {
        Some(rules) => Ok(rules.fork),
        None => Err(format!("no fork is known for block {}", header.number)),
    }
}

/// The number and the fork of an encoded block, unless something is wrong with its header.
fn about_block(config: &Config, block: &[u8]) -> Option<(u64, Fork)> {
    let raw = Reader::of_list(block).ok()?.raw().ok()?;
    let (header, _) = Header::decode(raw, config).ok()?;
    let fork = fork_of(config, &header).ok()?;
    Some((header.number, fork))
}

/// What has come with a block.
fn extras_of(payload: &Payload) -> Extras<'_> {
    Extras {
        listed: &payload.listed,
        access_list: &payload.access_list,
        proof: match &payload.combined_proof {
            Some(proof) => CombinedProof::Given(proof),
            None => CombinedProof::Missing,
        },
        made: Some(&payload.made),
        ..Extras::default()
    }
}

/// A hash for a list of transactions, each of which has its size before it.
fn hash_of_list(listed: &[Vec<u8>]) -> Hash {
    let mut all = Vec::new();
    for raw in listed {
        all.extend_from_slice(&(raw.len() as u64).to_be_bytes());
        all.extend_from_slice(raw);
    }
    sha256(&all)
}

/// What somebody has to do between `Node::start_save` and `Node::end_save`.
pub struct Save {
    blocks: Waiting,
    state: evm::Saving,
    number: u64,
    hash: Hash,
}

impl Save {
    /// Writes the state and waits for the disk, without the node.
    pub fn run(self) -> Saved {
        // After a power cut the state on disk has to be one after a block that is there.
        let synced = self.blocks.run();
        Saved {
            number: self.number,
            hash: self.hash,
            state: synced.and_then(|()| self.state.run(&self.hash)),
        }
    }
}

/// What `Save` has done.
pub struct Saved {
    number: u64,
    hash: Hash,
    state: Result<evm::Saved, String>,
}

/// What somebody has to do between `Node::end_save_apart` and `Node::end_forget`: find the
/// nodes in memory that states still need.
pub struct Forget {
    keeping: Keeping,
}

impl Forget {
    /// Finds them, without the node.
    pub fn run(self) -> Result<Reached, String> {
        self.keeping.run().map_err(is_damaged)
    }
}

fn is_damaged(problem: Unknown) -> String {
    format!("the state is damaged: {problem:?}")
}

impl Node {
    /// Starts from the first block and what is in the folder. Then `restore`
    /// has to run the blocks that came after the saved state.
    pub fn open(config: Config, first: Head, folder: &str) -> Result<(Node, Vec<Hash>), String> {
        // If a newer version has written the state, this says so before anything changes.
        let tries = format!("{folder}/tries");
        let label = Disk::label(&tries)?;
        let fork = fork_of(&config, &first.header)?;
        let first_bytes = first.header.encode(fork);
        let hash = first.header.hash;
        let mut highest = first.header.number;
        let mut blocks = Blocks::new(Lines::open(folder)?);
        blocks.add(first.header.clone(), fork, None, true);
        // The chain begins with it, even if there are no blocks right after it.
        blocks.set_head(&hash, &config)?;
        let mut places = Unsorted::default();
        let mut receipts_from = 0;
        let mut order = Vec::new();
        // Those whose transactions have no hashes in the index.
        let mut without = Vec::new();
        let mut is_empty = true;
        // This starts with the hash of the block that the state on disk is after.
        let synced = label.as_ref().and_then(|label| label.first_chunk::<32>());
        let each = |mut records: Vec<Record>| {
            if is_empty && !records.is_empty() {
                is_empty = false;
                if records.remove(0).header != first_bytes {
                    return Err(format!("{folder} has the blocks of another chain"));
                }
            }
            let decode = |_: &mut (), index: usize| {
                let record: &Record = &records[index];
                Header::decode(&record.header, &config)
            };
            let count = threads::processors();
            let headers = threads::share_out(records.len(), count, || (), decode);
            for (record, decoded) in records.iter().zip(headers) {
                let (header, rules) =
                    decoded.map_err(|error| format!("{folder}: a header is damaged: {error:?}"))?;
                let (number, hash) = (header.number, header.hash);
                match &record.starts {
                    Some(starts) => places.add(number, starts),
                    None => without.push((number, record.place, rules.fork)),
                }
                if !record.place.has_receipts() {
                    receipts_from = number + 1;
                }
                highest = std::cmp::max(highest, number);
                order.push(hash);
                blocks.add(header, rules.fork, Some(record.place), false);
                if order.len() % DROP_EVERY == 0 {
                    // The chain may have gone on from another block, but that one is near.
                    blocks.set_head(&hash, &config)?;
                    blocks.drop_old(number);
                }
            }
            Ok(())
        };
        // Both have much to read.
        let open = || Store::open(folder, synced, &hash, each);
        let (disk, store) = threads::beside(|| Disk::open(&tries), open);
        let (disk, label) = disk.ok_or("the thread that opens the state has died")??;
        let mut store = store?;
        if is_empty {
            store.add(&first_bytes, fork, &[], Some(&Ran::default()))?;
        }
        for (number, place, fork) in without {
            places.add(number, &starts_of(&store.read(&place)?.block, fork));
        }

        let seen = Arc::clone(&first.seen);
        let quick = Quick::new(config.chain_id, first.header.number);
        let mut node = Node {
            config,
            is_for_tests: false,
            runner: first,
            blocks,
            places: places.sort(),
            desk: Arc::default(),
            quick: Arc::new(quick),
            first: hash,
            head: hash,
            safe: NO_BLOCK,
            finalized: NO_BLOCK,
            invalid: BTreeMap::new(),
            listed: BTreeMap::new(),
            bad_blocks: store.bad(MOST_BAD_BLOCKS).into(),
            waiting: BTreeMap::new(),
            waiting_size: 0,
            ready: Vec::new(),
            again: Vec::new(),
            lost: NO_BLOCK,
            is_behind: false,
            target: NO_BLOCK,
            postponed: None,
            enode: None,
            record: None,
            peers: Vec::new(),
            to_call: None,
            fresh: Vec::new(),
            teller: None,
            events: Events::default(),
            filters: Filters::default(),
            urgent: Arc::new(AtomicUsize::new(0)),
            busy: Arc::new(AtomicUsize::new(0)),
            codes: Found::default(),
            patience: Duration::from_secs(MOST_SECONDS),
            each_time: Duration::from_millis(EACH_TIME),
            has_stopped: false,
            highest,
            counts: Counts::new(),
            pool: Pool::new(seen),
            jobs: Vec::new(),
            preproof: None,
            combine_from: None,
            timing: crate::combine::Timing::default(),
            tried: Tried::default(),
            has_builder: false,
            slow: BTreeSet::new(),
            store,
            kept_nodes: 0,
            saved: 0,
            saves: Vec::new(),
            failed: None,
            is_saving: false,
            is_going_over: false,
            saves_apart: false,
            problems: Vec::new(),
            last_flat: None,
            copied: None,
            wants_copy: false,
            receipts_from,
            progress: Vec::new(),
            flat_place: None,
            filler: None,
        };
        node.saved = node.runner.header.number;
        node.saves.push((node.saved, hash));
        node.load_state(disk, label)?;
        // Those before the saved state don't have to run again.
        order.retain(|hash| {
            node.blocks
                .number(hash)
                .is_some_and(|number| number > node.saved)
        });
        node.kept_nodes = node.runner.state.size();
        node.head = node.runner.header.hash;
        node.quick.set_number(node.runner.header.number);
        Ok((node, order))
    }

    /// Goes on from the state on disk, if there is one, or else puts the first one
    /// there.
    fn load_state(&mut self, disk: Disk, label: Option<Vec<u8>>) -> Result<(), String> {
        let first = self.first;
        let label = match label {
            Some(label) => label,
            None => {
                self.blocks.set_head(&first, &self.config)?;
                let root = self.runner.header.state_root;
                self.runner.state.set_disk(disk);
                // From then on, a start doesn't check the first block any more.
                self.store.sync()?;
                return self.runner.state.save(&root, &first);
            }
        };
        let mut hash = [0; 32];
        if label.len() >= 32 {
            hash.copy_from_slice(&label[..32]);
            self.progress = label[32..].to_vec();
        }
        // This block and those shortly before it have to be in memory.
        self.blocks.set_head(&hash, &self.config)?;
        let known = match self.blocks.recent_mut(&hash) {
            Some(known) => known,
            None => return Err(String::from("the state on disk is for an unknown block")),
        };
        known.has_state = true;
        let header = Header::clone(&known.header);
        if let Some(known) = self.blocks.recent_mut(&first) {
            known.has_state = first == hash;
        }
        let state = State::at_root(header.state_root, trie::Nodes::on(disk), Vec::new());
        self.saved = header.number;
        self.saves = vec![(header.number, header.hash)];
        self.runner = Head {
            hashes: self.hashes(&header),
            past: self.past(&header)?,
            header,
            state,
            crew: Arc::clone(&self.runner.crew),
            seen: Arc::clone(&self.runner.seen),
            next: Next::default(),
        };
        self.find_older_states()
    }

    /// Finds the states on disk after some of the blocks before the saved one, in case that
    /// the chain changes from there on.
    fn find_older_states(&mut self) -> Result<(), String> {
        let mut at = self.runner.header.parent_hash;
        let mut left = KEPT_STATES;
        while left > 0 {
            let (number, root, parent) = match self.block(&at) {
                Some(known) if known.was_run() => {
                    let header = &known.header;
                    (header.number, header.state_root, header.parent_hash)
                }
                _ => break,
            };
            if self.has_node(&root)? {
                self.saves.insert(0, (number, at));
                if let Some(known) = self.blocks.recent_mut(&at) {
                    known.has_state = true;
                }
            }
            at = parent;
            left -= 1;
        }
        Ok(())
    }

    /// What blocks from before the merge have to know, if one with this header is
    /// the last of them.
    pub(crate) fn past(&mut self, header: &Header) -> Result<Past, String> {
        let mut recent = Vec::new();
        let mut at = header.hash;
        while recent.len() <= MAX_AGE as usize {
            let header = match self.block(&at) {
                Some(known) if !known.header.difficulty.is_zero() => known.header.clone(),
                _ => break,
            };
            at = header.parent_hash;
            let mut hashes = Vec::new();
            if header.ommers_hash != NO_OMMERS {
                if let Some(stored) = self.body(&header.hash)? {
                    let body = decode_block(&stored.block)
                        .map_err(|error| format!("a block on disk is damaged: {error:?}"))?;
                    for ommer in &body.ommers {
                        hashes.push(keccak256(ommer));
                    }
                }
            }
            recent.push((Header::clone(&header), hashes));
        }
        let work = self.block(&header.hash).map(|known| known.work);
        Ok(Past::of(work.unwrap_or(header.difficulty), recent))
    }

    /// Runs a block again that is on disk, and makes it the head. Returns whether it could.
    pub fn restore(&mut self, hash: &Hash) -> Result<bool, String> {
        let could = self.run_again(hash)? && self.set_head(*hash);
        if could {
            self.clean()?;
        }
        Ok(could)
    }

    fn run_again(&mut self, hash: &Hash) -> Result<bool, String> {
        let (parent, place) = match self.block(hash) {
            Some(Known {
                header,
                place: Some(place),
                has_state: false,
                ..
            }) => (header.parent_hash, place),
            _ => return Ok(false),
        };
        if !self.go_to(&parent) {
            return Ok(false);
        }
        let stored = self.store.read(&place)?;
        self.runner
            .advance(
                &self.config,
                &stored.block,
                Extras {
                    access_list: &stored.access_list,
                    proof: CombinedProof::Checked,
                    ..Extras::default()
                },
            )
            .map_err(|error| format!("a block on disk is damaged: {error:?}"))?;
        if let Some(known) = self.blocks.recent_mut(hash) {
            known.has_state = true;
        }
        Ok(true)
    }

    /// If a block has no state any more, plans to run it and those before it again, from
    /// the newest one that has. Returns whether there is one.
    fn want_state(&mut self, hash: &Hash) -> bool {
        let mut again = Vec::new();
        let mut at = *hash;
        while again.len() < MOST_AGAIN {
            match self.block(&at) {
                Some(known) if known.has_state || self.find_state(&known) => {
                    if !again.is_empty() {
                        self.again = again;
                    }
                    return true;
                }
                Some(known) if known.place.is_some() && known.was_run() => {
                    again.push(at);
                    at = known.header.parent_hash;
                }
                _ => break,
            }
        }
        // Without this, nobody could tell why the node never follows that chain.
        if !again.is_empty() && self.lost != *hash {
            self.lost = *hash;
            let number = self.blocks.number(hash).unwrap_or(0);
            self.problems.push(format!(
                "the chain can't go on after block {number}, since the states there are gone"
            ));
        }
        false
    }

    /// Whether the state after a block that has none in memory any more is still on the disk. It
    /// is there again after this.
    fn find_state(&mut self, known: &Known) -> bool {
        let header = &known.header;
        if header.number > self.saved || !known.was_run() {
            return false;
        }
        if !matches!(self.has_node(&header.state_root), Ok(true)) {
            return false;
        }
        match self.blocks.recent_mut(&header.hash) {
            Some(known) => known.has_state = true,
            None => return false,
        }
        true
    }

    /// Runs the next one of those again.
    fn step_again(&mut self) -> Option<(u64, Hash, Status)> {
        let hash = self.again.pop()?;
        let number = self.block(&hash)?.header.number;
        let status = match self.run_again(&hash) {
            Ok(_) if self.block(&hash).is_some_and(|known| known.has_state) => {
                if self.waiting.contains_key(&hash) {
                    self.ready.push(hash);
                }
                Status::Valid
            }
            Ok(_) => {
                self.again.clear();
                Status::Waiting
            }
            Err(problem) => {
                self.again.clear();
                Status::Failed(problem)
            }
        };
        Some((number, hash, status))
    }

    pub(crate) fn add_known(
        &mut self,
        header: Header,
        fork: Fork,
        place: Option<Place>,
        has_state: bool,
    ) {
        if header.number > self.highest {
            self.highest = header.number;
        }
        self.blocks.add(header, fork, place, has_state);
    }

    // Looking things up.

    pub fn block(&self, hash: &Hash) -> Option<Known> {
        self.blocks.get(hash, &self.config)
    }

    /// The hash of the block with this number before the head, or of the head.
    pub fn at_number(&self, number: u64) -> Option<Hash> {
        self.blocks.at(number)
    }

    /// How many blocks are in memory with their headers. The index has the others.
    pub fn recent_blocks(&self) -> usize {
        self.blocks.count_recent()
    }

    /// The number of the block whose state is on disk.
    pub fn saved(&self) -> u64 {
        self.saved
    }

    pub fn head_header(&self) -> &Header {
        match self.blocks.recent(&self.head) {
            Some(known) => &known.header,
            // The head always is in memory.
            None => &self.runner.header,
        }
    }

    /// A block from the disk. The first one isn't there.
    pub fn body(&mut self, hash: &Hash) -> Result<Option<Stored>, String> {
        match self.block(hash) {
            Some(Known {
                place: Some(place), ..
            }) => Ok(Some(self.store.read(&place)?)),
            _ => Ok(None),
        }
    }

    /// The proof for the signatures that a block leaves out, or nothing if it isn't here or
    /// the block's fork has none. It is empty if the block leaves out nothing.
    pub fn combined_proof(&mut self, hash: &Hash) -> Result<Option<Vec<u8>>, String> {
        let (place, expected) = match self.block(hash) {
            Some(known) if known.fork >= Fork::Bogota8288 => {
                (known.place, known.header.combined_proof_hash)
            }
            _ => return Ok(None),
        };
        let proof = match place {
            Some(place) => self.store.combined_proof(&place)?,
            None => Vec::new(),
        };
        if proof.is_empty() && expected != NO_BYTES {
            return Ok(None);
        }
        if keccak256(&proof) != expected {
            return Err(String::from(
                "the EIP-8288 proof on disk does not match the header",
            ));
        }
        Ok(Some(proof))
    }

    /// The access list of a block, without the rest of it. One that has none gives nothing.
    pub fn access_list(&mut self, hash: &Hash) -> Result<Vec<u8>, String> {
        match self.block(hash) {
            Some(Known {
                place: Some(place), ..
            }) => self.store.access_list(&place),
            _ => Ok(Vec::new()),
        }
    }

    /// Notes where the transactions are of the blocks that have come to the store since the
    /// last time.
    fn note_written(&mut self) {
        for (number, starts) in self.store.take_written() {
            self.places.add(number, &starts);
        }
    }

    /// The blocks of the chain that may have a transaction, and its place in each. There is
    /// hardly ever more than one.
    pub(crate) fn may_have(&mut self, hash: &Hash) -> Vec<(Hash, usize)> {
        self.note_written();
        let mut out = Vec::new();
        for (number, index) in self.places.find(hash) {
            if let Some(block) = self.at_number(number) {
                out.push((block, index));
            }
        }
        out
    }

    /// What reads a block from the disk without this node.
    pub(crate) fn shelf(&mut self, place: &Place) -> Result<Shelf, String> {
        self.store.shelf(place)
    }

    pub(crate) fn desk(&self) -> &Arc<Desk> {
        &self.desk
    }

    /// The block of the chain that has a transaction, and its place in there.
    pub fn find_transaction(&mut self, hash: &Hash) -> Option<(Hash, usize)> {
        for (block, index) in self.may_have(hash) {
            let fork = self.block(&block)?.fork;
            let body = decode_block(&self.body(&block).ok()??.block).ok()?;
            if let Some(raw) = body.transactions.get(index) {
                if transaction_hash(raw, fork) == *hash {
                    return Some((block, index));
                }
            }
        }
        None
    }

    /// Whether the chain has a transaction, or had it in a block that another one has
    /// replaced, without a look at the disk. Nobody can make another one for which this is
    /// true.
    fn has_transaction(&self, hash: &Hash) -> bool {
        for (number, _) in self.places.find(hash) {
            if self.blocks.at(number).is_some() {
                return true;
            }
        }
        false
    }

    fn is_in_chain(&self, block: &Hash) -> bool {
        self.blocks.is_in_chain(block)
    }

    /// A transaction that waits for a block.
    pub fn waiting_transaction(&self, hash: &Hash) -> Option<&[u8]> {
        self.pool.find(hash)
    }

    /// The one that other nodes call this, as they send it to each other, which is with
    /// its blobs.
    pub fn whole_transaction(&self, payload_hash: &Hash) -> Option<Vec<u8>> {
        self.pool.find_whole(payload_hash)
    }

    /// Whether the transaction that other nodes call this is here.
    pub fn has_payload(&self, payload_hash: &Hash) -> bool {
        self.pool.has_payload(payload_hash) || self.has_transaction(payload_hash)
    }

    /// What other nodes call a transaction that waits.
    pub fn payload_hash(&self, hash: &Hash) -> Option<Hash> {
        self.pool.payload_hash(hash)
    }

    /// The nonce of the next transaction of an account after those that wait.
    pub fn next_nonce(&mut self, address: &Address) -> Option<u64> {
        let head = self.head;
        let nonce = self.state(&head)?.nonce(address);
        Some(self.pool.next_nonce(address, nonce))
    }

    /// The receipts of a block, unless they weren't kept.
    pub fn receipts(&mut self, hash: &Hash) -> Result<Option<Vec<Receipt>>, String> {
        let place = match self.block(hash) {
            Some(Known {
                place: Some(place), ..
            }) => place,
            // The first block has no transactions.
            Some(_) => return Ok(Some(Vec::new())),
            None => return Ok(None),
        };
        let encoded = match self.store.receipts(&place)? {
            Some(encoded) => encoded,
            None => return Ok(None),
        };
        let mut out = Vec::with_capacity(encoded.len());
        for bytes in &encoded {
            let receipt = Receipt::decode(bytes)
                .map_err(|error| format!("a receipt on disk is damaged: {error:?}"))?;
            out.push(receipt);
        }
        Ok(Some(out))
    }

    /// The state after a block for a question that others answer, or nothing if it isn't known.
    pub(crate) fn visit(&mut self, block: &Hash) -> Option<Result<Visit, String>> {
        let codes = match self.codes.lock() {
            Ok(mut codes) => std::mem::take(&mut *codes),
            Err(_) => Vec::new(),
        };
        // Users could name any number of contracts.
        if !codes.is_empty() && self.runner.state.count_codes() < MOST_CODES {
            self.runner.state.keep_codes(codes);
        }
        if !self.go_to(block) {
            return None;
        }
        Some(self.runner.share().map(|head| {
            let lent = Arc::new(Lent {
                head,
                config: Arc::new(self.config.clone()),
                codes: Arc::clone(&self.codes),
                busy: Arc::clone(&self.busy),
                patience: self.patience,
            });
            if *block == self.head {
                self.quick.lend(&lent);
            }
            lent.visit()
        }))
    }

    /// Makes a block on top of any other, with just these transactions, or else
    /// with the best of those that wait. Also returns the blobs that it knows. Only
    /// tests want that.
    pub fn build_on(
        &mut self,
        parent: &Hash,
        wanted: &Attributes,
        transactions: Option<&[Vec<u8>]>,
        extra_data: Vec<u8>,
    ) -> Result<(Built, Sidecar), String> {
        if !self.go_to(parent) {
            return Err(String::from("the state after the parent isn't there"));
        }
        let mut best = Vec::new();
        if transactions.is_none() {
            best = self.best_transactions(wanted.timestamp);
        }
        let choice = Choosing {
            has_all: transactions.is_some(),
            extra_data,
            ..Choosing::most(u64::MAX)
        };
        let all = transactions.unwrap_or(&best);
        let built = self
            .runner
            .build(&self.config, wanted, all, choice)
            .map_err(|error| format!("no block can be made: {error:?}"))?;
        let blobs = self.pool.blobs_of(&built.transactions, built.fork);
        Ok((built, blobs))
    }

    /// Adds a block of this node's own to the chain, as its new head. Only tests
    /// want that.
    pub fn commit(&mut self, built: &Built) -> Result<Hash, String> {
        let withdrawals: &[Vec<u8>] = &built.withdrawals;
        let has_withdrawals = built.fork >= Fork::Shanghai;
        let block = chain::encode_block(
            &built.header.encode(built.fork),
            &built.transactions,
            has_withdrawals.then_some(withdrawals),
        );
        let hash = self.add_block_with(&block, Some(&built.combined_proof))?;
        self.set_head(hash);
        self.clean_pool();
        Ok(hash)
    }

    /// Bounded by the pool limit. A new connection has no prior inventory.
    pub fn pool_announcements(&self) -> Vec<(u8, usize, Hash)> {
        self.pool.announcements()
    }

    /// The transactions that wait, with their senders, nonces and whether one
    /// before them is missing.
    pub fn pool_content(&mut self) -> Vec<(Address, u64, bool, Vec<u8>)> {
        let head = self.head;
        if !self.go_to(&head) {
            return Vec::new();
        }
        self.pool.content(&mut self.runner.state)
    }

    /// How many transactions could go into a block after those before them, and how many can't
    /// yet.
    pub fn pool_counts(&mut self) -> [usize; 2] {
        let head = self.head;
        if !self.go_to(&head) {
            return [0, 0];
        }
        self.pool.counts(&mut self.runner.state)
    }

    /// The fork that the head is in.
    pub fn fork(&self) -> Fork {
        let head = self.block(&self.head);
        head.map_or(Fork::Paris, |known| known.fork)
    }

    /// The number of the oldest block before the head whose state is here.
    pub fn oldest_state(&self) -> u64 {
        let mut oldest = self.head_header().number;
        while oldest > 0 {
            let before = self.at_number(oldest - 1);
            match before.and_then(|hash| self.blocks.recent(&hash)) {
                Some(known) if known.has_state => oldest -= 1,
                _ => break,
            }
        }
        oldest
    }

    /// What somebody needs to run a block without having the state. Returns nothing if
    /// the state there isn't known.
    pub fn witness(&mut self, parent: &Hash, block: &[u8]) -> Result<Option<Witness>, Error> {
        if !self.go_to(parent) {
            return Ok(None);
        }
        let mut witness = self.runner.witness(&self.config, block)?;
        let mut at = *parent;
        while let Some(known) = self.block(&at) {
            witness.headers.push(known.header.encode(known.fork));
            if has_enough_headers(&witness, &known.header) {
                break;
            }
            at = known.header.parent_hash;
        }
        witness.headers.reverse();
        Ok(Some(witness))
    }

    /// Runs an encoded block again after its parent, and returns the traces of its
    /// transactions, or only of the one at some place. Returns nothing if the state
    /// there isn't known.
    pub fn trace_block(
        &mut self,
        parent: &Hash,
        block: &[u8],
        only: Option<usize>,
        options: &TraceOptions,
    ) -> Option<Result<Vec<Trace>, Error>> {
        if self.go_to(parent) {
            Some(self.runner.trace_block(&self.config, block, only, options))
        } else {
            None
        }
    }

    // Questions that can take long.

    /// From now on, calls may be stopped.
    pub fn start_question(&mut self) {
        self.has_stopped = false;
        let brake = Brake::new(Arc::clone(&self.urgent), self.patience);
        self.runner.state.brake = Some(Box::new(brake));
    }

    /// Whether to give up on the question.
    pub fn must_stop(&mut self) -> bool {
        match &mut self.runner.state.brake {
            Some(brake) => brake.is_on(),
            None => false,
        }
    }

    /// Ends what `start_question` has begun. If this says why the question was stopped,
    /// its answer is wrong.
    pub fn end_question(&mut self) -> Option<Stop> {
        let stop = self.runner.state.brake.take()?.stop;
        self.has_stopped = stop == Some(Stop::Waiting);
        stop
    }

    /// The state after a block, if it is still there.
    pub fn state(&mut self, hash: &Hash) -> Option<&mut State> {
        if self.go_to(hash) {
            Some(&mut self.runner.state)
        } else {
            None
        }
    }

    /// The hashes of a block and those before it, from the newest on.
    pub(crate) fn hashes(&self, header: &Header) -> Vec<(u64, Hash)> {
        let mut out = vec![(header.number, header.hash)];
        let mut parent = header.parent_hash;
        while out.len() < KNOWN_HASHES {
            match self.block(&parent) {
                Some(known) => {
                    out.push((known.header.number, parent));
                    parent = known.header.parent_hash;
                }
                None => break,
            }
        }
        out
    }

    /// Takes the runner to a block. Returns whether the state there is known.
    fn go_to(&mut self, hash: &Hash) -> bool {
        let header = match self.block(hash) {
            Some(known) if known.has_state => known.header,
            _ => return false,
        };
        if self.runner.header.hash != *hash {
            self.runner.past = match self.past(&header) {
                Ok(past) => past,
                Err(_) => return false,
            };
            self.runner.hashes = self.hashes(&header);
            self.runner.header = Header::clone(&header);
        }
        self.runner.state.go_to(header.state_root);
        true
    }

    /// Whether a block is the other one or comes before it.
    pub(crate) fn is_before(&self, hash: &Hash, other: &Hash) -> bool {
        let Some(number) = self.blocks.number(hash) else {
            return false;
        };
        let mut at = *other;
        loop {
            let Some(last) = self.blocks.number(&at) else {
                return false;
            };
            if last <= number {
                return at == *hash;
            }
            if self.blocks.is_in_chain(&at) {
                return self.blocks.at(number) == Some(*hash);
            }
            // All that aren't in the chain are in memory.
            at = match self.blocks.recent(&at) {
                Some(known) => known.header.parent_hash,
                None => return false,
            };
        }
    }

    // Blocks from the consensus layer.

    /// Whether these are the transactions and withdrawals that a header stands for.
    pub fn fits(
        header: &Header,
        transactions: &[Vec<u8>],
        withdrawals: Option<&[Vec<u8>]>,
    ) -> bool {
        let withdrawals = match withdrawals {
            Some(items) => trie::ordered_root(items),
            None => [0; 32],
        };
        trie::ordered_root(transactions) == header.transactions_root
            && withdrawals == header.withdrawals_root
    }

    /// Takes a block. If its parent isn't here yet, the block waits for it.
    pub fn insert(&mut self, payload: Payload) -> Status {
        if payload.number > self.highest {
            self.highest = payload.number;
        }
        if let Some(known) = self.block(&payload.hash) {
            // Until the state after a later block is here, nobody knows this of those
            // that haven't been run.
            let is_valid = known.was_run() || self.is_in_chain(&payload.hash);
            if !is_valid {
                return Status::Waiting;
            }
            return match self.look_for_listed(&payload) {
                Ok(()) => Status::Valid,
                Err(problem) => Status::Failed(problem),
            };
        }
        if let Some(last_valid) = self.last_valid(&payload) {
            return Status::Invalid {
                last_valid,
                reason: String::from("a block before this one is invalid"),
            };
        }
        match self.block(&payload.parent_hash) {
            Some(known) if known.has_state => self.run(&payload),
            Some(_) => {
                let parent = payload.parent_hash;
                if self.want_state(&parent) {
                    self.wait(payload);
                }
                Status::Waiting
            }
            None => {
                self.wait(payload);
                Status::Waiting
            }
        }
    }

    /// The threads that run blocks, which can do other work for them too.
    pub fn crew(&self) -> &Arc<Crew> {
        &self.runner.crew
    }

    /// What the checks of the transactions in the pool have found.
    pub fn seen(&self) -> &Arc<Seen> {
        &self.runner.seen
    }

    /// Lets the crew begin with a payload that somebody still reads, if its block comes right
    /// after the one that has run last. `expect_nothing` has to come before anything but
    /// `insert`.
    pub fn expect(&mut self, payload: &Underway) {
        let (Some(list), Some(hash)) = (payload.list(), payload.hash()) else {
            return;
        };
        let parent = self.runner.header.hash;
        if payload.parent_hash() != Some(parent) || self.blocks.contains(&hash) {
            return;
        }
        if self.block(&parent).is_some_and(|known| known.has_state) {
            self.runner.expect(list);
        }
    }

    pub fn expect_nothing(&mut self) {
        self.runner.expect_nothing();
    }

    /// Tidies up after the last block, which is best while nobody waits for the node.
    pub fn settle(&mut self) {
        self.runner.settle();
    }

    /// Whether a valid block has all transactions that the consensus layer has listed for
    /// it last, except for those that couldn't be in there.
    pub fn has_listed(&self, block: &Hash) -> bool {
        match self.listed.get(block) {
            Some((_, has_listed)) => *has_listed,
            None => true,
        }
    }

    fn note_listed(&mut self, payload: &Payload, has_listed: bool) {
        if payload.listed.is_empty() {
            self.listed.remove(&payload.hash);
            return;
        }
        if self.listed.len() >= MOST_LISTED {
            self.listed.clear();
        }
        self.listed
            .insert(payload.hash, (hash_of_list(&payload.listed), has_listed));
    }

    /// For a block that has been run already, with other transactions in the list. Whether
    /// they could be in there depends on the state after its last transaction, so it runs
    /// again, if the state before it is still here.
    fn look_for_listed(&mut self, payload: &Payload) -> Result<(), String> {
        let is_known = match self.listed.get(&payload.hash) {
            Some((hash, _)) => *hash == hash_of_list(&payload.listed),
            None => payload.listed.is_empty(),
        };
        if is_known || !self.go_to(&payload.parent_hash) {
            return Ok(());
        }
        let result = self
            .runner
            .advance(&self.config, &payload.block, extras_of(payload));
        match result {
            Ok(traces) => {
                self.note_listed(payload, traces.has_listed);
                Ok(())
            }
            Err(error) => Err(format!("a valid block fails: {error:?}")),
        }
    }

    /// Transactions from the pool that other nodes should have in the next block, as far as
    /// they fit into a list.
    pub fn list(&mut self) -> Vec<Vec<u8>> {
        let head = self.head;
        let mut out = Vec::new();
        if self.is_behind || !self.go_to(&head) {
            return out;
        }
        let mut size = 0;
        let time = self.runner.header.timestamp.saturating_add(1);
        for raw in self.best_transactions(time) {
            if counts(&raw) && size + raw.len() <= MOST_LISTED_BYTES {
                size += raw.len();
                out.push(raw);
            }
        }
        out
    }

    /// For a block that is or comes after one that has been found invalid, the
    /// newest valid one before it.
    fn last_valid(&mut self, payload: &Payload) -> Option<Hash> {
        if let Some(last_valid) = self.invalid.get(&payload.hash) {
            return Some(*last_valid);
        }
        let last_valid = *self.invalid.get(&payload.parent_hash)?;
        self.add_invalid(payload.hash, last_valid);
        Some(last_valid)
    }

    /// Notes an invalid block, and with it those that wait for it.
    fn add_invalid(&mut self, hash: Hash, last_valid: Hash) {
        if self.invalid.len() >= MOST_INVALID {
            self.invalid.clear();
        }
        self.invalid.insert(hash, last_valid);
        let mut found = vec![hash];
        while let Some(parent) = found.pop() {
            for payload in self.waiting.remove(&parent).unwrap_or_default() {
                self.waiting_size -= payload.size();
                self.invalid.insert(payload.hash, last_valid);
                found.push(payload.hash);
            }
        }
    }

    /// Notes blocks that come one after another, the first of them after an invalid one. So the
    /// consensus layer hears of it when it asks for the last one again, which is all that it
    /// knows of them.
    pub fn refuse_after(&mut self, hash: &Hash, later: &[Hash]) {
        let last_valid = match self.invalid.get(hash) {
            Some(last_valid) => *last_valid,
            None => return,
        };
        for hash in later {
            self.add_invalid(*hash, last_valid);
        }
    }

    fn wait(&mut self, mut payload: Payload) {
        // These would take more room than the block itself.
        payload.made.transactions = None;
        payload.made.list = None;
        let size = payload.size();
        if self.waiting_size + size > MOST_WAITING {
            return;
        }
        let same = self.waiting.entry(payload.parent_hash).or_default();
        for other in same.iter() {
            if other.hash == payload.hash {
                return;
            }
        }
        same.push(payload);
        self.waiting_size += size;
    }

    /// Drops those that can't come after the finalized block any more.
    fn drop_waiting(&mut self) {
        let least = match self.block(&self.finalized) {
            Some(known) => known.header.number,
            None => return,
        };
        let mut size = 0;
        self.waiting.retain(|_, payloads| {
            payloads.retain(|payload| {
                let stays = payload.number > least;
                if !stays {
                    size += payload.size();
                }
                stays
            });
            !payloads.is_empty()
        });
        self.waiting_size -= size;
    }

    fn run(&mut self, payload: &Payload) -> Status {
        if !self.go_to(&payload.parent_hash) {
            return Status::Waiting;
        }
        let start = Instant::now();
        if let Some((number, fork)) = about_block(&self.config, &payload.block) {
            // The last block has to be on the disk before this one can count.
            if let Err(problem) = self.store.begin_block(number, &payload.block, fork) {
                return Status::Failed(problem);
            }
            self.note_written();
        }
        let result = self
            .runner
            .advance(&self.config, &payload.block, extras_of(payload));
        if result.is_err() {
            self.store.give_up();
        }
        let traces = match result {
            Ok(traces) => {
                self.note_listed(payload, traces.has_listed);
                let gas = self.runner.header.gas_used;
                self.counts.add(gas, start.elapsed());
                traces
            }
            Err(Error::Unknown(problem)) => {
                return Status::Failed(format!("the state is damaged: {problem:?}"));
            }
            // The block can come again with it.
            Err(Error::MissingProof) => return Status::Waiting,
            Err(error) => {
                self.counts.invalid += 1;
                self.add_invalid(payload.hash, payload.parent_hash);
                if self.bad_blocks.len() >= MOST_BAD_BLOCKS {
                    self.bad_blocks.pop_front();
                }
                self.bad_blocks.push_back(payload.block.to_vec());
                let reason = format!("{error:?}");
                // The node can go on without it.
                if let Err(problem) = self.store.add_bad(payload, &reason) {
                    self.problems.push(problem);
                }
                return Status::Invalid {
                    last_valid: payload.parent_hash,
                    reason,
                };
            }
        };
        let proof = payload.combined_proof.as_deref().unwrap_or_default();
        match self.keep_block(&payload.block, &traces, true, proof) {
            Ok(()) => Status::Valid,
            Err(problem) => Status::Failed(problem),
        }
    }

    /// Takes a block from someone who vouches for it, such as from a file, and
    /// runs it on top of its parent. Returns its hash. If it isn't valid, this
    /// says why.
    pub fn add_block(&mut self, block: &[u8]) -> Result<Hash, String> {
        self.add_block_with(block, None)
    }

    /// The same with the proof for the signatures that the block leaves out, if somebody
    /// has it.
    pub fn add_block_with(&mut self, block: &[u8], proof: Option<&[u8]>) -> Result<Hash, String> {
        let body = decode_block(block).map_err(|error| format!("{error:?}"))?;
        let hash = keccak256(&body.header);
        if self.blocks.contains(&hash) {
            return Ok(hash);
        }
        let (header, _) =
            Header::decode(&body.header, &self.config).map_err(|error| format!("{error:?}"))?;
        if !self.go_to(&header.parent_hash) {
            return Err(String::from("the state before this block isn't known"));
        }
        let traces = self
            .runner
            .advance(
                &self.config,
                block,
                Extras {
                    proof: proof.map_or(CombinedProof::Missing, CombinedProof::Given),
                    ..Extras::default()
                },
            )
            .map_err(|error| format!("{error:?}"))?;
        self.keep_block(block, &traces, false, proof.unwrap_or_default())?;
        Ok(hash)
    }

    /// Runs encoded blocks one after another, and makes the last one the head.
    /// Returns how many there are.
    pub fn import(&mut self, bytes: &[u8]) -> Result<u64, String> {
        let mut blocks = Reader::new(bytes);
        let mut count = 0;
        let mut last = None;
        while !blocks.is_empty() {
            let block = blocks
                .raw()
                .map_err(|error| format!("after block {count}: {error:?}"))?;
            let hash = self
                .add_block(block)
                .map_err(|error| format!("the block after {count} others: {error}"))?;
            last = Some(hash);
            count += 1;
        }
        if let Some(hash) = last {
            self.set_head(hash);
        }
        Ok(count)
    }

    /// Keeps the block that has just been run. `prepared` is what `prepare_block` has made of
    /// it, if anybody has.
    fn keep_block(
        &mut self,
        block: &[u8],
        traces: &Traces,
        has_begun: bool,
        combined_proof: &[u8],
    ) -> Result<(), String> {
        let header = self.runner.header.clone();
        let hash = header.hash;
        let fork = fork_of(&self.config, &header)?;
        let encoded = header.encode(fork);
        let ran = Ran {
            access_list: Arc::clone(&traces.access_list),
            receipts: Arc::clone(&traces.receipts),
            combined_proof: Arc::new(combined_proof.to_vec()),
            senders: Arc::clone(&traces.senders),
        };
        let place = match has_begun {
            true => self.store.end_block(encoded.clone(), &ran),
            false => None,
        };
        let place = match place {
            Some(place) => place,
            None => {
                let (place, starts) = self.store.add(&encoded, fork, block, Some(&ran))?;
                self.places.add(header.number, &starts);
                place
            }
        };
        self.add_known(header, fork, Some(place), true);
        if self.waiting.contains_key(&hash) {
            self.ready.push(hash);
        }
        self.clean()
    }

    /// Runs one of the blocks whose parents have come since. Returns its number,
    /// its hash and what became of it.
    pub fn step(&mut self) -> Option<(u64, Hash, Status)> {
        if !self.again.is_empty() {
            return self.step_again();
        }
        let parent = self.ready.pop()?;
        let mut payloads = self.waiting.remove(&parent)?;
        let payload = payloads.pop()?;
        self.waiting_size -= payload.size();
        if !payloads.is_empty() {
            self.waiting.insert(parent, payloads);
            self.ready.push(parent);
        }
        let status = if self.blocks.contains(&payload.hash) {
            Status::Valid
        } else {
            self.run(&payload)
        };
        if status == Status::Valid {
            self.catch_up(&payload.hash);
        }
        Some((payload.number, payload.hash, status))
    }

    /// After each block: moves a state to the disk now and then, and forgets those of
    /// old blocks if there are many nodes in memory.
    fn clean(&mut self) -> Result<(), String> {
        let is_full = self.runner.state.size() >= 2 * self.kept_nodes + SPARE_NODES;
        let is_saved = match self.saves_apart {
            true => Ok(false),
            false => self.save(),
        };
        let is_saved = match is_saved {
            Ok(is_saved) => is_saved,
            Err(problem) => {
                // The block is fine, even if the disk is full.
                self.problems.push(problem);
                false
            }
        };
        if is_saved {
            self.write_flat();
        } else if is_full {
            self.forget_old(Vec::new())?;
        }
        let newest = std::cmp::min(self.saved, self.head_header().number);
        self.blocks.drop_old(newest);
        Ok(())
    }

    /// What has gone wrong since the last time, without harm to a block.
    pub fn take_problems(&mut self) -> Vec<String> {
        self.look_at_flat();
        std::mem::take(&mut self.problems)
    }

    /// Forgets the nodes in memory that no state needs any more, and those that a save has
    /// brought to the disk.
    fn forget_old(&mut self, written: Vec<Hash>) -> Result<(), String> {
        match self.start_forget(written) {
            Some(forget) => {
                let reached = forget.run();
                self.end_forget(reached).map(|_| ())
            }
            // Somebody else does it.
            None => Ok(()),
        }
    }

    /// The same in two parts. Between them, somebody has to run what this returns, and others
    /// can use the node.
    fn start_forget(&mut self, written: Vec<Hash>) -> Option<Forget> {
        let least = self.runner.header.number.saturating_sub(KEPT_STATES);
        // The states after one that was saved need that one.
        while self.saves.len() > 1 && self.saves[1].0 <= least {
            self.saves.remove(0);
        }
        let mut roots = Vec::new();
        for known in self.blocks.all_recent_mut() {
            if known.has_state {
                if known.header.number < least {
                    known.has_state = false;
                } else {
                    roots.push(known.header.state_root);
                }
            }
        }
        self.settle();
        let keeping = self.runner.state.start_keep(roots, written)?;
        Some(Forget { keeping })
    }

    /// Ends what `end_save_apart` has begun. It takes long to drop what this returns, but that
    /// doesn't need the node.
    pub fn end_forget(&mut self, reached: Result<Reached, String>) -> Result<Reached, String> {
        self.settle();
        let state = &mut self.runner.state;
        let ended = match reached {
            Ok(reached) => state.end_keep(Ok(reached)).map_err(is_damaged),
            Err(problem) => {
                state.stop_keep();
                Err(problem)
            }
        };
        self.kept_nodes = self.runner.state.size();
        ended
    }

    /// A block that most likely stays in the chain: the finalized one, or one far enough
    /// before the head if that one is older.
    fn sure(&self) -> Option<Hash> {
        let least = self.head_header().number.saturating_sub(KEPT_STATES / 2);
        match self.block(&self.finalized) {
            Some(known) if known.header.number >= least => Some(self.finalized),
            _ => self.at_number(least),
        }
    }

    // Blocks from other nodes.

    /// The block that has to come from other nodes first: the last head that was
    /// chosen, or the oldest one before it that hasn't come.
    pub fn wanted(&self) -> Option<Hash> {
        if !self.ready.is_empty() || !self.again.is_empty() {
            return None;
        }
        let mut parents = BTreeMap::new();
        let mut newest = None;
        for (parent, payloads) in &self.waiting {
            for payload in payloads {
                parents.insert(payload.hash, *parent);
                if newest.is_none_or(|(number, _)| number < payload.number) {
                    newest = Some((payload.number, payload.hash));
                }
            }
        }
        let mut at = if self.is_behind {
            self.target
        } else {
            newest?.1
        };
        while let Some(parent) = parents.get(&at) {
            at = *parent;
        }
        if self.blocks.contains(&at) || self.invalid.contains_key(&at) {
            None
        } else {
            Some(at)
        }
    }

    /// Makes a valid block the head until the one that the consensus layer has chosen
    /// is here, if it comes after the head.
    pub fn follow(&mut self, hash: &Hash) {
        if !self.catch_up(hash) && self.is_behind && self.is_before(&self.head, hash) {
            self.set_head(*hash);
        }
    }

    /// Does what the consensus layer has chosen before if this valid block is the one that
    /// was missing. It may not say it again. Returns whether it is that one.
    fn catch_up(&mut self, hash: &Hash) -> bool {
        match self.postponed.take() {
            Some(choice) if choice.head == *hash => {
                self.choose(&choice);
                true
            }
            other => {
                self.postponed = other;
                false
            }
        }
    }

    /// Moves the state after a finalized block to the disk, if the last time is long
    /// ago.
    pub fn save(&mut self) -> Result<bool, String> {
        match self.start_save()? {
            Some(save) => {
                self.end_save(save.run())?;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// The same in two parts, since the disk can take long. Between them, somebody has to run
    /// what this returns, and others can use the node.
    pub fn start_save(&mut self) -> Result<Option<Save>, String> {
        if self.is_saving() {
            return Ok(None);
        }
        let hash = match self.sure() {
            Some(hash) => hash,
            None => return Ok(None),
        };
        let header = match self.block(&hash) {
            Some(known) if known.has_state => known.header.clone(),
            _ => return Ok(None),
        };
        if header.number < self.saved + SAVE_EVERY {
            return Ok(None);
        }
        if self
            .failed
            .is_some_and(|last| last.elapsed().as_secs() < SAVE_AGAIN)
        {
            return Ok(None);
        }
        self.failed = Some(Instant::now());
        let blocks = self.store.start_sync()?;
        self.settle();
        let state = self.runner.state.start_save(&header.state_root)?;
        // Until the end, nothing else may write to the disk.
        self.is_saving = true;
        Ok(Some(Save {
            blocks,
            state,
            number: header.number,
            hash: header.hash,
        }))
    }

    /// Ends what `start_save` has begun.
    pub fn end_save(&mut self, saved: Saved) -> Result<(), String> {
        let written = self.end_write(saved)?;
        self.forget_old(written)
    }

    /// The same, but somebody has to run what this returns without the node, and give that
    /// to `end_forget`.
    pub fn end_save_apart(&mut self, saved: Saved) -> Result<Option<Forget>, String> {
        let written = self.end_write(saved)?;
        Ok(self.start_forget(written))
    }

    fn end_write(&mut self, saved: Saved) -> Result<Vec<Hash>, String> {
        self.is_saving = false;
        self.settle();
        let written = self.runner.state.end_save(saved.state)?;
        self.saved = saved.number;
        self.saves.push((saved.number, saved.hash));
        self.failed = None;
        Ok(written)
    }

    /// Whether somebody is between `start_save` and `end_save`, or `end_forget`, or ends a copy.
    /// New tables and copies have to wait for that.
    pub fn is_saving(&self) -> bool {
        self.is_saving || self.is_going_over || self.runner.state.is_keeping()
    }

    // The head.

    pub fn choose(&mut self, choice: &Forkchoice) -> Choice {
        if choice.head == NO_BLOCK {
            return Choice::Invalid(None);
        }
        self.target = choice.head;
        if let Some(last_valid) = self.invalid.get(&choice.head) {
            return Choice::Invalid(Some(*last_valid));
        }
        let number = match self.block(&choice.head) {
            Some(known) if known.was_run() || self.is_in_chain(&choice.head) => known.header.number,
            _ => {
                self.is_behind = true;
                self.postponed = Some(*choice);
                return Choice::Unknown;
            }
        };
        self.is_behind = false;
        self.postponed = None;
        let is_known = |hash: &Hash| *hash == NO_BLOCK || self.is_before(hash, &choice.head);
        if self.is_in_chain(&choice.head) {
            if let Some(finalized) = self.blocks.number(&self.finalized) {
                if number < finalized {
                    return Choice::Old;
                }
            }
        }
        if !is_known(&choice.finalized) || !is_known(&choice.safe) {
            return Choice::Refused;
        }
        let returned = self.leaving(&choice.head);
        let taken = match returned.is_empty() {
            true => BTreeSet::new(),
            false => self.joining(&choice.head),
        };
        if !self.set_head(choice.head) {
            // Whoever heard that it is the head would build on it.
            self.is_behind = true;
            self.postponed = Some(*choice);
            return Choice::Unknown;
        }
        let fork = self.fork();
        self.safe = choice.safe;
        self.finalized = choice.finalized;
        self.drop_waiting();
        self.want_state(&choice.head);
        for raw in returned {
            if !taken.contains(&transaction_hash(&raw, fork)) {
                // One that isn't valid any more is gone.
                let _ = self.add_transaction(raw);
            }
        }
        self.clean_pool();
        Choice::Taken
    }

    /// Drops what can't wait any more after the head.
    fn clean_pool(&mut self) {
        let (head, fork) = (self.head, self.fork());
        if !self.pool.is_empty() && self.go_to(&head) {
            let Head { header, state, .. } = &mut self.runner;
            self.pool.clean(&self.config, header, fork, state);
        }
    }

    /// The transactions that wait, in the order for a block at this time after the
    /// one that the runner is at.
    fn best_transactions(&mut self, time: u64) -> Vec<Vec<u8>> {
        match (
            self.config.rules_at(time),
            chain::next_base_fee(&self.runner.header),
        ) {
            (Some(rules), Some(base_fee)) => {
                let state = &mut self.runner.state;
                self.pool.best(state, &base_fee, rules.fork)
            }
            _ => Vec::new(),
        }
    }

    /// The transactions of the blocks that leave the chain if this becomes its
    /// head, from the oldest on.
    fn leaving(&mut self, head: &Hash) -> Vec<Vec<u8>> {
        let mut at = *head;
        while !self.is_in_chain(&at) {
            match self.block(&at) {
                Some(known) => at = known.header.parent_hash,
                None => return Vec::new(),
            }
        }
        let common = match self.block(&at) {
            Some(known) => known.header.number,
            None => return Vec::new(),
        };
        let last = self.head_header().number;
        let mut out = Vec::new();
        if last - common > MOST_RETURNED {
            return out;
        }
        let mut number = common + 1;
        while number <= last {
            if let Some(hash) = self.at_number(number) {
                if let Ok(Some(stored)) = self.body(&hash) {
                    if let Ok(body) = decode_block(&stored.block) {
                        out.extend(body.transactions);
                    }
                }
            }
            number += 1;
        }
        out
    }

    /// The hashes of the transactions in the blocks up to this one that aren't in the chain
    /// yet. The index can't tell, since it also has those of the blocks that are leaving.
    fn joining(&mut self, head: &Hash) -> BTreeSet<Hash> {
        let mut out = BTreeSet::new();
        let mut at = *head;
        while !self.is_in_chain(&at) {
            let (parent, fork) = match self.block(&at) {
                Some(known) => (known.header.parent_hash, known.fork),
                None => break,
            };
            if let Ok(Some(stored)) = self.body(&at) {
                if let Ok(body) = decode_block(&stored.block) {
                    for raw in &body.transactions {
                        out.insert(transaction_hash(raw, fork));
                    }
                }
            }
            at = parent;
        }
        out
    }

    /// Answers some questions without the node.
    pub fn quick(&self) -> &Arc<Quick> {
        &self.quick
    }

    /// Makes a block the head. Returns false if older ones that this needs are damaged on the
    /// disk, and then nothing has changed.
    pub(crate) fn set_head(&mut self, head: Hash) -> bool {
        let (mut added, removed) = match self.blocks.set_head(&head, &self.config) {
            Ok(changes) => changes,
            Err(problem) => {
                self.problems.push(problem);
                return false;
            }
        };
        self.head = head;
        // In this order, since who has heard of a block must not see the state before it.
        self.quick.take_back();
        self.quick.set_number(self.head_header().number);
        self.pool.bell.ring();
        if !removed.is_empty() {
            self.counts.reorgs += 1;
        }
        for block in removed {
            self.events.add(Event::Removed(block));
        }
        while let Some(block) = added.pop() {
            self.events.add(Event::Added(block));
        }
        true
    }

    // New blocks.

    /// Notes that a block is wanted on top of the head, and returns the name
    /// under which it can be fetched.
    pub fn ask(&mut self, version: u64, wanted: Attributes) -> [u8; 8] {
        let mut message = version.to_be_bytes().to_vec();
        message.extend_from_slice(&self.head);
        message.extend_from_slice(&wanted.timestamp.to_be_bytes());
        message.extend_from_slice(&wanted.prev_randao);
        message.extend_from_slice(&wanted.coinbase);
        message.extend_from_slice(&wanted.parent_beacon_root);
        message.extend_from_slice(&wanted.slot_number.to_be_bytes());
        message.extend_from_slice(&wanted.gas_limit.to_be_bytes());
        for withdrawal in &wanted.withdrawals {
            message.extend_from_slice(withdrawal);
        }
        message.extend_from_slice(&hash_of_list(&wanted.listed));
        let mut id = [0u8; 8];
        id.copy_from_slice(&sha256(&message)[..8]);
        for job in &self.jobs {
            if job.id == id {
                return id;
            }
        }
        if self.jobs.len() >= MOST_JOBS {
            self.jobs.remove(0);
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        self.jobs.push(Job {
            proof_window: crate::combine::window(wanted.timestamp, now),
            id,
            parent: self.head,
            wanted,
            built: None,
            combining: Combining::default(),
            is_fetched: false,
            since: Instant::now(),
            begun: None,
        });
        self.pool.bell.ring();
        id
    }

    /// Rings when `start_build` or `start_rehearsal` may have something to do that they didn't
    /// have before.
    pub fn bell(&self) -> &Arc<Bell> {
        &self.pool.bell
    }

    /// After how long there will be something for `start_build`, if nobody rings before that.
    pub fn next_build(&self) -> Option<Duration> {
        let job = self.jobs.last()?;
        if job.is_fetched || job.parent != self.head {
            return None;
        }
        self.after(job.begun, BUILD_EVERY)
    }

    /// The same for `start_rehearsal`.
    pub fn next_rehearsal(&self) -> Option<Duration> {
        if self.pool.is_empty() || self.is_behind || self.tried.head != self.head {
            return None;
        }
        self.after(self.tried.begun, TRY_EVERY)
    }

    /// When to use new transactions, if there are any since the last time.
    fn after(&self, begun: Option<(Instant, u64)>, every: u128) -> Option<Duration> {
        let (start, before) = begun?;
        if before == self.pool.taken {
            return None;
        }
        Some(Duration::from_millis(every as u64).saturating_sub(start.elapsed()))
    }

    /// If the newest block that is wanted could be better, gives somebody what it takes to
    /// make it.
    pub fn start_build(&mut self) -> Option<Builder> {
        let taken = self.pool.taken;
        let job = self.jobs.last_mut()?;
        if job.is_fetched || job.since.elapsed().as_secs() > MOST_BUILDING {
            return None;
        }
        // If the head has changed since, nobody will fetch it.
        if job.parent != self.head {
            return None;
        }
        if let Some((start, before)) = job.begun {
            if before == taken || start.elapsed().as_millis() < BUILD_EVERY {
                return None;
            }
        }
        job.begun = Some((Instant::now(), taken));
        let (id, parent, wanted) = (job.id, job.parent, job.wanted.clone());
        let time = match job.built {
            None => CHOOSING_TIME,
            Some(_) => LONG_TIME,
        };
        if !self.go_to(&parent) {
            return self.fail_build(String::from("the state after its parent isn't there"));
        }
        let transactions = self.fast_transactions(wanted.timestamp);
        let state = match self.runner.state.share() {
            Ok(state) => state,
            Err(problem) => return self.fail_build(problem),
        };
        let head = Head {
            header: self.runner.header.clone(),
            hashes: self.runner.hashes.clone(),
            past: self.runner.past.clone(),
            state,
            crew: Arc::clone(&self.runner.crew),
            seen: Arc::clone(&self.runner.seen),
            next: Next::default(),
        };
        Some(Builder {
            id,
            config: self.config.clone(),
            head,
            wanted,
            transactions,
            time,
            each: self.each_time,
        })
    }

    fn fail_build(&mut self, problem: String) -> Option<Builder> {
        self.counts.failed_builds += 1;
        self.problems
            .push(format!("no block can be made: {problem}"));
        None
    }

    /// Takes the new block, if it is better than the last one and nobody has that yet.
    pub fn end_build(&mut self, builder: &Builder, built: Built) {
        self.note_slow(&built);
        let blobs = self.pool.blobs_of(&built.transactions, built.fork);
        // A transaction whose blobs have gone meanwhile would make it useless.
        if blobs.blobs.len() as u64 * BLOB_GAS != built.header.blob_gas_used {
            return;
        }
        for job in &mut self.jobs {
            if job.id != builder.id || job.is_fetched {
                continue;
            }
            // With more time, or without those that took it, there may be room for others.
            if !built.slow.is_empty() || (built.is_cut && builder.time < LONG_TIME) {
                job.begun = None;
            }
            let is_better = match &job.built {
                Some((old, _)) => built.fees >= old.fees,
                None => true,
            };
            if is_better {
                job.combining.shorten(&built);
                job.built = Some((built, blobs));
            }
            return;
        }
    }

    /// Gives somebody the best transactions of the pool to run on the state after the head, if
    /// they haven't yet. The result has to go to `end_rehearsal`.
    pub fn start_rehearsal(&mut self) -> Option<Rehearsal> {
        let head = self.head;
        // A block that has just run is probably the next head.
        if self.pool.is_empty() || self.is_behind || self.runner.header.parent_hash == head {
            return None;
        }
        if self.tried.head != head {
            self.tried = Tried {
                head,
                ..Tried::default()
            };
        }
        let taken = self.pool.taken;
        if let Some((start, before)) = self.tried.begun {
            if before == taken || start.elapsed().as_millis() < TRY_EVERY {
                return None;
            }
        }
        if !self.go_to(&head) {
            return None;
        }
        let parent = &self.runner.header;
        let most_gas = parent.gas_limit.saturating_mul(TRIED_BLOCKS);
        if self.tried.gas >= most_gas {
            return None;
        }
        let gas_left = most_gas - self.tried.gas;
        let time = parent.timestamp.saturating_add(BLOCK_TIME);
        let wanted = Attributes {
            timestamp: time,
            prev_randao: parent.prev_randao,
            coinbase: parent.coinbase,
            withdrawals: Vec::new(),
            parent_beacon_root: parent.parent_beacon_root,
            slot_number: parent.slot_number.saturating_add(1),
            gas_limit: parent.gas_limit,
            listed: Vec::new(),
        };
        let (rules, base_fee) = (self.config.rules_at(time)?, chain::next_base_fee(parent)?);
        let known = &self.tried.hashes;
        let state = &mut self.runner.state;
        let first = self
            .pool
            .first_unknown(state, &base_fee, rules.fork, MOST_TRIED, known);
        let (mut hashes, mut raw) = (Vec::with_capacity(first.len()), Vec::new());
        for (hash, bytes) in first {
            hashes.push(hash);
            raw.push(bytes);
        }
        self.tried.begun = Some((Instant::now(), taken));
        self.tried.under_way.clear();
        self.tried.is_over = Arc::default();
        let is_over = &self.tried.is_over;
        let rehearsal = self
            .runner
            .rehearse(&self.config, &wanted, &raw, gas_left, is_over);
        match rehearsal {
            Ok(Some(rehearsal)) => {
                self.tried.under_way = hashes;
                Some(rehearsal)
            }
            Ok(None) => None,
            Err(problem) => {
                self.problems.push(problem);
                None
            }
        }
    }

    /// Lets those stop that run just now, since the consensus layer wants something.
    pub fn stop_rehearsal(&mut self) {
        self.tried.is_over.store(1, Ordering::Relaxed);
    }

    /// The same if nobody should use what they find.
    pub(crate) fn forget_rehearsal(&mut self) {
        self.stop_rehearsal();
        self.tried = Tried::default();
    }

    /// Keeps what a rehearsal has found.
    pub fn end_rehearsal(&mut self, rehearsed: Rehearsed) {
        let under_way = std::mem::take(&mut self.tried.under_way);
        if under_way.is_empty() {
            return;
        }
        self.runner.state.keep_codes(rehearsed.codes);
        self.tried.gas = self.tried.gas.saturating_add(rehearsed.gas);
        let has_all = rehearsed.done.len() == under_way.len();
        for index in rehearsed.done {
            if let Some(hash) = under_way.get(index) {
                self.tried.hashes.insert(*hash);
            }
        }
        if !has_all {
            // The rest is for the next time.
            if let Some((_, taken)) = &mut self.tried.begun {
                *taken = 0;
            }
        }
    }

    /// Whether the block with this name isn't there yet, but somebody makes it.
    pub fn is_building(&self, id: &[u8]) -> bool {
        for job in &self.jobs {
            if job.id == id {
                return self.has_builder && job.built.is_none();
            }
        }
        false
    }

    /// The block with this name and its blobs. If nobody makes them in advance, it is made
    /// now. If somebody should have and it isn't ready, it has no transactions, since the
    /// consensus layer doesn't wait long.
    pub fn build(&mut self, id: &[u8]) -> Result<Option<(&Built, &Sidecar)>, String> {
        let mut at = 0;
        while at < self.jobs.len() && self.jobs[at].id != id {
            at += 1;
        }
        if at == self.jobs.len() {
            return Ok(None);
        }
        self.jobs[at].is_fetched = true;
        if self.jobs[at].built.is_none() {
            let mut made = self.make(at, !self.has_builder);
            if made.is_err() && !self.has_builder {
                made = self.make(at, false);
            }
            let made = made.map_err(|error| format!("no block can be made: {error:?}"))?;
            self.jobs[at].built = Some(made);
        }
        let job = &self.jobs[at];
        Ok(match &job.built {
            Some((built, blobs)) => Some((job.combining.shorter.as_ref().unwrap_or(built), blobs)),
            None => None,
        })
    }

    /// Makes the block for a job now.
    fn make(&mut self, at: usize, has_transactions: bool) -> Result<(Built, Sidecar), Error> {
        let parent = self.jobs[at].parent;
        if !self.go_to(&parent) {
            return Err(Error::ParentHash);
        }
        let mut transactions = Vec::new();
        if has_transactions {
            transactions = self.fast_transactions(self.jobs[at].wanted.timestamp);
        }
        let choosing = in_time(CHOOSING_TIME, self.each_time);
        let wanted = &self.jobs[at].wanted;
        let built = self
            .runner
            .build(&self.config, wanted, &transactions, choosing)?;
        self.note_slow(&built);
        let blobs = self.pool.blobs_of(&built.transactions, built.fork);
        Ok((built, blobs))
    }

    /// The best transactions without those that take too long.
    fn fast_transactions(&mut self, time: u64) -> Vec<Vec<u8>> {
        let mut transactions = self.best_transactions(time);
        if !self.slow.is_empty() {
            transactions.retain(|raw| !self.slow.contains(&keccak256(raw)));
        }
        transactions
    }

    fn note_slow(&mut self, built: &Built) {
        for raw in &built.slow {
            if self.slow.len() >= MOST_SLOW {
                self.slow.clear();
            }
            self.slow.insert(keccak256(raw));
        }
    }

    /// Takes a transaction into the pool, or says why not.
    pub fn add_transaction(&mut self, raw: Vec<u8>) -> Result<Hash, String> {
        if let Some(hash) = self.offer_transaction(&raw, false)? {
            return Ok(hash);
        }
        let problem = String::from("the proofs of the blobs are wrong");
        if !has_right_proofs(&raw) {
            return Err(problem);
        }
        self.offer_transaction(&raw, true)?.ok_or(problem)
    }

    /// The same, but returns nothing if the proofs of the blobs have to be checked
    /// first. That takes long, so whoever shares the node does it without holding it.
    pub fn offer_transaction(
        &mut self,
        raw: &[u8],
        are_checked: bool,
    ) -> Result<Option<Hash>, String> {
        self.take_offer(&Offer::read(raw, self.fork())?, are_checked)
    }

    /// The same for one that has been read already, by the rules of the head's fork.
    pub fn take_offer(&mut self, offer: &Offer, are_checked: bool) -> Result<Option<Hash>, String> {
        let head = self.head;
        if !self.go_to(&head) {
            return Err(String::from("the state after the head isn't there"));
        }
        let Head { header, state, .. } = &mut self.runner;
        let before = self.pool.taken;
        let added = self
            .pool
            .add(&self.config, header, state, offer, are_checked)?;
        if let (Some(hash), true) = (added, self.pool.taken > before) {
            if let Some(staging) = &mut self.preproof
                && self.pool.can_stage(&hash, header)
            {
                staging.accept(offer);
            }
            self.events.add(Event::Waits(hash));
            if !self.peers.is_empty()
                && let Some(item) = self.pool.announcement(&hash)
            {
                self.fresh.push(item);
                if let Some(teller) = &self.teller {
                    teller.unpark();
                }
            }
        }
        Ok(added)
    }

    /// The type and size of each transaction that has come since the last call, and
    /// what other nodes call it.
    pub fn take_fresh(&mut self) -> Vec<(u8, usize, Hash)> {
        let mut fresh = std::mem::take(&mut self.fresh);
        fresh.retain(|(_, _, hash)| self.pool.may_announce(hash));
        fresh
    }

    /// Whether blobs have a proof for each cell in the fork of the head.
    pub fn has_cells(&self) -> bool {
        match self.block(&self.head) {
            Some(known) => wants_cells(known.fork),
            None => false,
        }
    }

    /// A blob by its hash, as its place in the blobs of a transaction.
    pub fn blob(&self, hash: &Hash) -> Option<(&Sidecar, usize)> {
        self.pool.blob(hash, self.has_cells())
    }

    /// How many bytes the files have.
    pub fn disk_size(&self) -> u64 {
        self.store.size()
    }

    pub fn pooled(&self) -> usize {
        self.pool.len()
    }
}
