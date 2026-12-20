// The blocks that a node knows, and what it does with them.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::time::{Duration, Instant};

use chain::transaction_hash;
use chain::{Attributes, Built, Config, Error, Head, Header, Past, Receipt, Transaction, Trial};
use chain::{Changes, Choosing, Extras, Limits, Simulated, Simulation, SimulationError};
use chain::{MAX_AGE, NO_OMMERS, TimeLimits, Traces, counts, decode_block, has_enough_headers};
use disk::Disk;
use engine::{Forkchoice, Payload};
use evm::{Address, Brake, Fork, Hash, State, Stop, Trace, TraceOptions, Uses, Witness};
use hashes::{keccak256, sha256};
use rlp::Reader;
use u256::U256;

use crate::blobs::{Sidecar, has_right_proofs, wants_cells};
use crate::events::{Event, Events, Filters};
use crate::metrics::Counts;
use crate::pool::Pool;
use crate::store::{Place, Store, Stored, hashes_of};

/// How many blocks before the newest always keep their states.
pub(crate) const KEPT_STATES: u64 = 256;
/// How many blocks a contract can ask about, and one more for a call in the
/// newest block itself.
const KNOWN_HASHES: usize = 257;
/// How many nodes of tries may pile up before the old ones go.
const SPARE_NODES: usize = 1_000_000;
/// After so many blocks the state goes to the disk again.
const SAVE_EVERY: u64 = 64;
/// How much larger than one state the files for it may be at a start.
pub(crate) const SPARE_BYTES: u64 = 1 << 30;
/// How many bytes of blocks may wait for their parents.
const MOST_WAITING: usize = 512 << 20;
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
/// How much gas the transactions of this node's own blocks may use, so that
/// they are ready in time.
const OWN_BLOCK_GAS: u64 = 60_000_000;
/// For how many milliseconds this node chooses transactions for a block of its own. The
/// consensus client waits for about a second.
const CHOOSING_TIME: u64 = 400;
/// How many milliseconds one of them may take, unless somebody says otherwise.
const EACH_TIME: u64 = 200;
/// How many transactions that took longer the node remembers.
const MOST_SLOW: usize = 4096;
/// How often it tries to make a block ahead of time, if something more important comes
/// in between.
const MOST_PREPARED: usize = 5;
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

/// A valid block.
pub struct Known {
    pub header: Header,
    pub fork: Fork,
    /// Nothing for the first block.
    pub place: Option<Place>,
    /// The sum of all difficulties up to this block.
    pub work: U256,
    pub(crate) has_state: bool,
}

impl Known {
    /// Whether this node has run the block at some time.
    pub fn was_run(&self) -> bool {
        self.has_state || self.place.is_none_or(|place| place.has_receipts())
    }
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
struct Job {
    id: [u8; 8],
    parent: Hash,
    wanted: Attributes,
    /// One from before somebody fetches it, for the case that no other can be made then.
    spare: Option<(Built, Sidecar)>,
    /// How often the node has tried to make that one better.
    tries: usize,
    /// The block and the blobs of its transactions.
    built: Option<(Built, Sidecar)>,
}

/// Which transactions the node takes for a block of its own.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Wish {
    None,
    /// The best, unless there is something more important to do.
    Spare,
    Best,
}

pub struct Node {
    pub config: Config,
    /// Whether users may make any block that they like.
    pub is_for_tests: bool,
    /// Runs the blocks. It has the states after many of them, and is at one.
    pub(crate) runner: Head,
    pub(crate) blocks: BTreeMap<Hash, Known>,
    /// The blocks up to the head, by their numbers.
    pub(crate) chain: BTreeMap<u64, Hash>,
    /// The places in blocks of all transactions, by the transaction's hash and
    /// then the block's.
    pub(crate) places: BTreeMap<(Hash, Hash), usize>,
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
    /// Whether the last choice of a head was one that isn't known.
    pub is_behind: bool,
    /// The last head that the consensus layer has chosen, also if it isn't known.
    pub target: Hash,
    /// The name by which other nodes can call this one, if they can.
    pub enode: Option<String>,
    /// The other nodes that this one is connected to.
    pub peers: Vec<Neighbor>,
    /// The names of nodes that a user wants it to call, if it can call any.
    pub to_call: Option<Vec<String>>,
    /// Transactions that other nodes haven't been told of.
    fresh: Vec<(u8, usize, Hash)>,
    pub events: Events,
    pub filters: Filters,
    /// How many requests of the consensus layer wait for this node. Questions of users
    /// stop for them.
    pub urgent: Arc<AtomicUsize>,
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
    jobs: Vec<Job>,
    /// Transactions that take too long for a block of this node's own.
    slow: BTreeSet<Hash>,
    pub(crate) store: Store,
    /// How many nodes the tries had when the old ones last went.
    pub(crate) kept_nodes: usize,
    /// The number of the block whose state is on disk.
    pub(crate) saved: u64,
    /// This block and those before it whose states are there too and may still be needed.
    pub(crate) saves: Vec<(u64, Hash)>,
    /// The blocks whose states go to new files just now, if any do.
    pub(crate) copied: Option<Vec<Hash>>,
    /// Whether a user wants that.
    pub(crate) wants_copy: bool,
    /// The number of the first block from which on all have receipts.
    pub(crate) receipts_from: u64,
    /// How far a state from other nodes had come when it was last made safe, as whoever
    /// gets it has put it.
    pub(crate) progress: Vec<u8>,
}

pub(crate) fn fork_of(config: &Config, header: &Header) -> Result<Fork, String> {
    match config.rules_of(header.number, header.timestamp, &header.difficulty) {
        Some(rules) => Ok(rules.fork),
        None => Err(format!("no fork is known for block {}", header.number)),
    }
}

/// What has come with a block.
fn extras_of(payload: &Payload) -> Extras<'_> {
    Extras {
        listed: &payload.listed,
        access_list: &payload.access_list,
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

impl Node {
    /// Starts from the first block and what is in the folder. Then `restore`
    /// has to run the blocks that came after the saved state.
    pub fn open(config: Config, first: Head, folder: &str) -> Result<(Node, Vec<Hash>), String> {
        let (mut store, mut records) = Store::open(folder)?;
        let fork = fork_of(&config, &first.header)?;
        let first_bytes = first.header.encode(fork);
        if records.is_empty() {
            store.add(&first_bytes, fork, &[], &[], Some(&[]))?;
        } else if records.remove(0).header != first_bytes {
            return Err(format!("{folder} has the blocks of another chain"));
        }

        let hash = first.header.hash;
        let first_number = first.header.number;
        let mut node = Node {
            config,
            is_for_tests: false,
            runner: first,
            blocks: BTreeMap::new(),
            chain: BTreeMap::new(),
            places: BTreeMap::new(),
            first: hash,
            head: hash,
            safe: NO_BLOCK,
            finalized: NO_BLOCK,
            invalid: BTreeMap::new(),
            listed: BTreeMap::new(),
            bad_blocks: VecDeque::new(),
            waiting: BTreeMap::new(),
            waiting_size: 0,
            ready: Vec::new(),
            is_behind: false,
            target: NO_BLOCK,
            enode: None,
            peers: Vec::new(),
            to_call: None,
            fresh: Vec::new(),
            events: Events::default(),
            filters: Filters::default(),
            urgent: Arc::new(AtomicUsize::new(0)),
            patience: Duration::from_secs(MOST_SECONDS),
            each_time: Duration::from_millis(EACH_TIME),
            has_stopped: false,
            highest: 0,
            counts: Counts::default(),
            pool: Pool::new(),
            jobs: Vec::new(),
            slow: BTreeSet::new(),
            store,
            kept_nodes: 0,
            saved: 0,
            saves: Vec::new(),
            copied: None,
            wants_copy: false,
            receipts_from: 0,
            progress: Vec::new(),
        };
        let header = node.runner.header.clone();
        node.saved = header.number;
        node.saves.push((header.number, header.hash));
        node.add_known(header, fork, None, true);

        let mut order = Vec::new();
        for record in records {
            let (header, rules) = Header::decode(&record.header, &node.config)
                .map_err(|error| format!("{folder}: a header is damaged: {error:?}"))?;
            order.push(header.hash);
            let hashes = match record.hashes {
                Some(hashes) => hashes,
                None => hashes_of(&node.store.read(&record.place)?.block, rules.fork),
            };
            node.add_places(&header.hash, &hashes);
            if !record.place.has_receipts() {
                node.receipts_from = header.number + 1;
            }
            node.add_known(header, rules.fork, Some(record.place), false);
        }
        node.load_state(folder)?;
        node.kept_nodes = node.runner.state.size();
        // There may be no blocks right after it.
        node.chain.insert(first_number, hash);
        node.set_head(node.runner.header.hash);
        Ok((node, order))
    }

    /// Goes on from the state on disk, if there is one, or else puts the first one
    /// there.
    fn load_state(&mut self, folder: &str) -> Result<(), String> {
        let (disk, label) = Disk::open(&format!("{folder}/tries"))?;
        let first = self.first;
        let label = match label {
            Some(label) => label,
            None => {
                let root = self.runner.header.state_root;
                self.runner.state.set_disk(disk);
                return self.runner.state.save(&root, &first);
            }
        };
        let mut hash = [0; 32];
        if label.len() >= 32 {
            hash.copy_from_slice(&label[..32]);
            self.progress = label[32..].to_vec();
        }
        let known = match self.blocks.get_mut(&hash) {
            Some(known) => known,
            None => return Err(String::from("the state on disk is for an unknown block")),
        };
        known.has_state = true;
        let header = known.header.clone();
        if let Some(known) = self.blocks.get_mut(&first) {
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
        };
        Ok(())
    }

    /// What blocks from before the merge have to know, if one with this header is
    /// the last of them.
    pub(crate) fn past(&mut self, header: &Header) -> Result<Past, String> {
        let mut recent = Vec::new();
        let mut at = header.hash;
        while recent.len() <= MAX_AGE as usize {
            let header = match self.blocks.get(&at) {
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
            recent.push((header, hashes));
        }
        let work = self.blocks.get(&header.hash).map(|known| known.work);
        Ok(Past::of(work.unwrap_or(header.difficulty), recent))
    }

    /// Runs a block again that is on disk. Returns whether it could.
    pub fn restore(&mut self, hash: &Hash) -> Result<bool, String> {
        let (parent, place) = match self.blocks.get(hash) {
            Some(Known {
                header,
                place: Some(place),
                has_state: false,
                ..
            }) => (header.parent_hash, *place),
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
                    ..Extras::default()
                },
            )
            .map_err(|error| format!("a block on disk is damaged: {error:?}"))?;
        if let Some(known) = self.blocks.get_mut(hash) {
            known.has_state = true;
        }
        self.set_head(*hash);
        self.clean()?;
        Ok(true)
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
        let mut work = header.difficulty;
        if let Some(parent) = self.blocks.get(&header.parent_hash) {
            work = work.wrapping_add(&parent.work);
        }
        let known = Known {
            fork,
            place,
            work,
            has_state,
            header,
        };
        self.blocks.insert(known.header.hash, known);
    }

    /// Notes where the transactions of a block are.
    pub(crate) fn add_places(&mut self, block: &Hash, hashes: &[u8]) {
        for (index, hash) in hashes.as_chunks::<32>().0.iter().enumerate() {
            self.places.insert((*hash, *block), index);
        }
    }

    // Looking things up.

    pub fn block(&self, hash: &Hash) -> Option<&Known> {
        self.blocks.get(hash)
    }

    /// The hash of the block with this number before the head, or of the head.
    pub fn at_number(&self, number: u64) -> Option<Hash> {
        self.chain.get(&number).copied()
    }

    /// The number of the block whose state is on disk.
    pub fn saved(&self) -> u64 {
        self.saved
    }

    pub fn head_header(&self) -> &Header {
        &self.blocks[&self.head].header
    }

    /// A block from the disk. The first one isn't there.
    pub fn body(&mut self, hash: &Hash) -> Result<Option<Stored>, String> {
        match self.blocks.get(hash) {
            Some(Known {
                place: Some(place), ..
            }) => {
                let place = *place;
                Ok(Some(self.store.read(&place)?))
            }
            _ => Ok(None),
        }
    }

    /// The block of the chain that has a transaction, and its place in there.
    pub fn find_transaction(&self, hash: &Hash) -> Option<(Hash, usize)> {
        let range = (*hash, [0; 32])..=(*hash, [0xff; 32]);
        for ((_, block), index) in self.places.range(range) {
            if self.is_in_chain(block) {
                return Some((*block, *index));
            }
        }
        None
    }

    fn is_in_chain(&self, block: &Hash) -> bool {
        match self.blocks.get(block) {
            Some(known) => self.chain.get(&known.header.number) == Some(block),
            None => false,
        }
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
        self.pool.has_payload(payload_hash) || self.find_transaction(payload_hash).is_some()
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
        let place = match self.blocks.get(hash) {
            Some(Known {
                place: Some(place), ..
            }) => *place,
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

    /// Finds out what a transaction would do after a block. Returns nothing if
    /// the state there isn't known.
    pub fn attempt(
        &mut self,
        block: &Hash,
        changes: &Changes,
        transaction: &Transaction,
        limits: Limits,
    ) -> Option<Result<Trial, Error>> {
        if self.go_to(block) {
            let runner = &mut self.runner;
            Some(runner.attempt(&self.config, changes, transaction, limits))
        } else {
            None
        }
    }

    /// The same, and adds what the call uses of the state.
    pub fn find_uses(
        &mut self,
        block: &Hash,
        changes: &Changes,
        transaction: &Transaction,
        uses: &mut Uses,
    ) -> Option<Result<Trial, Error>> {
        if self.go_to(block) {
            let runner = &mut self.runner;
            Some(runner.find_uses(&self.config, changes, transaction, uses))
        } else {
            None
        }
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
            most_gas: u64::MAX,
            time: None,
            extra_data,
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
        let hash = self.add_block(&block)?;
        self.set_head(hash);
        self.clean_pool();
        Ok(hash)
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

    /// The fork that the head is in.
    pub fn fork(&self) -> Fork {
        let head = self.blocks.get(&self.head);
        head.map_or(Fork::Paris, |known| known.fork)
    }

    /// The number of the oldest block before the head whose state is here.
    pub fn oldest_state(&self) -> u64 {
        let mut oldest = self.head_header().number;
        while oldest > 0 {
            match self
                .chain
                .get(&(oldest - 1))
                .and_then(|hash| self.blocks.get(hash))
            {
                Some(known) if known.has_state => oldest -= 1,
                _ => break,
            }
        }
        oldest
    }

    /// Runs blocks of calls after a block, none of which stays. Returns nothing if
    /// the state there isn't known.
    pub fn simulate(
        &mut self,
        block: &Hash,
        wanted: &Simulation,
    ) -> Option<Result<Vec<Simulated>, SimulationError>> {
        if self.go_to(block) {
            Some(self.runner.simulate(&self.config, wanted))
        } else {
            None
        }
    }

    /// What somebody needs to run a block without having the state. Returns nothing if
    /// the state there isn't known.
    pub fn witness(&mut self, parent: &Hash, block: &[u8]) -> Result<Option<Witness>, Error> {
        if !self.go_to(parent) {
            return Ok(None);
        }
        let mut witness = self.runner.witness(&self.config, block)?;
        let mut at = *parent;
        while let Some(known) = self.blocks.get(&at) {
            witness.headers.push(known.header.encode(known.fork));
            if has_enough_headers(&witness, &known.header) {
                break;
            }
            at = known.header.parent_hash;
        }
        witness.headers.reverse();
        Ok(Some(witness))
    }

    /// The same as `attempt`, with a trace of what it does.
    pub fn trace_attempt(
        &mut self,
        block: &Hash,
        changes: &Changes,
        transaction: &Transaction,
        options: &TraceOptions,
    ) -> Option<Result<Trace, Error>> {
        if self.go_to(block) {
            let runner = &mut self.runner;
            Some(runner.trace_attempt(&self.config, changes, transaction, options))
        } else {
            None
        }
    }

    /// Tries calls one after the other, and traces them.
    pub fn trace_attempts(
        &mut self,
        block: &Hash,
        changes: &Changes,
        calls: &[(Transaction, TraceOptions)],
    ) -> Option<Result<Vec<Trace>, Error>> {
        if self.go_to(block) {
            Some(self.runner.trace_attempts(&self.config, changes, calls))
        } else {
            None
        }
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
            match self.blocks.get(&parent) {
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
        let header = match self.blocks.get(hash) {
            Some(known) if known.has_state => known.header.clone(),
            _ => return false,
        };
        if self.runner.header.hash != *hash {
            self.runner.past = match self.past(&header) {
                Ok(past) => past,
                Err(_) => return false,
            };
            self.runner.hashes = self.hashes(&header);
            self.runner.header = header.clone();
        }
        self.runner.state.go_to(header.state_root);
        true
    }

    /// Whether a block is the other one or comes before it.
    pub(crate) fn is_before(&self, hash: &Hash, other: &Hash) -> bool {
        let number = match self.blocks.get(hash) {
            Some(known) => known.header.number,
            None => return false,
        };
        let mut at = *other;
        loop {
            let header = match self.blocks.get(&at) {
                Some(known) => &known.header,
                None => return false,
            };
            if header.number <= number {
                return at == *hash;
            }
            if self.chain.get(&header.number) == Some(&at) {
                return self.chain.get(&number) == Some(hash);
            }
            at = header.parent_hash;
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
            Some(items) => trie::ordered_root(items.to_vec()),
            None => [0; 32],
        };
        trie::ordered_root(transactions.to_vec()) == header.transactions_root
            && withdrawals == header.withdrawals_root
    }

    /// Takes a block. If its parent isn't here yet, the block waits for it.
    pub fn insert(&mut self, payload: Payload) -> Status {
        if payload.number > self.highest {
            self.highest = payload.number;
        }
        if let Some(known) = self.blocks.get(&payload.hash) {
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
        match self.blocks.get(&payload.parent_hash) {
            Some(known) if known.has_state => self.run(&payload),
            Some(_) => Status::Waiting,
            None => {
                self.wait(payload);
                Status::Waiting
            }
        }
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
        let time = self.runner.header.timestamp + 1;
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

    fn add_invalid(&mut self, hash: Hash, last_valid: Hash) {
        if self.invalid.len() >= MOST_INVALID {
            self.invalid.clear();
        }
        self.invalid.insert(hash, last_valid);
    }

    fn wait(&mut self, payload: Payload) {
        let size = payload.block.len() + payload.access_list.len();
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

    fn run(&mut self, payload: &Payload) -> Status {
        if !self.go_to(&payload.parent_hash) {
            return Status::Waiting;
        }
        let start = Instant::now();
        let result = self
            .runner
            .advance(&self.config, &payload.block, extras_of(payload));
        let traces = match result {
            Ok(traces) => {
                self.note_listed(payload, traces.has_listed);
                self.counts.valid += 1;
                self.counts.gas += self.runner.header.gas_used;
                self.counts.time += start.elapsed();
                traces
            }
            Err(Error::Unknown(problem)) => {
                return Status::Failed(format!("the state is damaged: {problem:?}"));
            }
            Err(error) => {
                self.counts.invalid += 1;
                self.add_invalid(payload.hash, payload.parent_hash);
                if self.bad_blocks.len() >= MOST_BAD_BLOCKS {
                    self.bad_blocks.pop_front();
                }
                self.bad_blocks.push_back(payload.block.clone());
                return Status::Invalid {
                    last_valid: payload.parent_hash,
                    reason: format!("{error:?}"),
                };
            }
        };
        match self.keep_block(&payload.block, &traces) {
            Ok(()) => Status::Valid,
            Err(problem) => Status::Failed(problem),
        }
    }

    /// Takes a block from someone who vouches for it, such as from a file, and
    /// runs it on top of its parent. Returns its hash. If it isn't valid, this
    /// says why.
    pub fn add_block(&mut self, block: &[u8]) -> Result<Hash, String> {
        let body = decode_block(block).map_err(|error| format!("{error:?}"))?;
        let hash = keccak256(&body.header);
        if self.blocks.contains_key(&hash) {
            return Ok(hash);
        }
        let (header, _) =
            Header::decode(&body.header, &self.config).map_err(|error| format!("{error:?}"))?;
        if !self.go_to(&header.parent_hash) {
            return Err(String::from("the state before this block isn't known"));
        }
        let traces = self
            .runner
            .advance(&self.config, block, Extras::default())
            .map_err(|error| format!("{error:?}"))?;
        self.keep_block(block, &traces)?;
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

    /// Keeps the block that has just been run.
    fn keep_block(&mut self, block: &[u8], traces: &Traces) -> Result<(), String> {
        let header = self.runner.header.clone();
        let hash = header.hash;
        let fork = fork_of(&self.config, &header)?;
        let (place, hashes) = self.store.add(
            &header.encode(fork),
            fork,
            block,
            &traces.access_list,
            Some(&traces.receipts),
        )?;
        self.add_places(&header.hash, &hashes);
        self.add_known(header, fork, Some(place), true);
        if self.waiting.contains_key(&hash) {
            self.ready.push(hash);
        }
        self.clean()
    }

    /// Runs one of the blocks whose parents have come since. Returns its number,
    /// its hash and what became of it.
    pub fn step(&mut self) -> Option<(u64, Hash, Status)> {
        let parent = self.ready.pop()?;
        let mut payloads = self.waiting.remove(&parent)?;
        let payload = payloads.pop()?;
        self.waiting_size -= payload.block.len() + payload.access_list.len();
        if !payloads.is_empty() {
            self.waiting.insert(parent, payloads);
            self.ready.push(parent);
        }
        let status = if self.blocks.contains_key(&payload.hash) {
            Status::Valid
        } else {
            self.run(&payload)
        };
        Some((payload.number, payload.hash, status))
    }

    /// After each block: moves a state to the disk now and then, and forgets those of
    /// old blocks if there are many nodes in memory.
    fn clean(&mut self) -> Result<(), String> {
        let is_full = self.runner.state.size() >= 2 * self.kept_nodes + SPARE_NODES;
        if !self.save()? && is_full {
            self.forget_old()?;
        }
        Ok(())
    }

    fn forget_old(&mut self) -> Result<(), String> {
        let least = self.runner.header.number.saturating_sub(KEPT_STATES);
        // The states after one that was saved need that one.
        while self.saves.len() > 1 && self.saves[1].0 <= least {
            self.saves.remove(0);
        }
        let mut roots = Vec::new();
        for known in self.blocks.values_mut() {
            if known.has_state {
                if known.header.number < least {
                    known.has_state = false;
                } else {
                    roots.push(known.header.state_root);
                }
            }
        }
        self.runner
            .state
            .keep(&roots)
            .map_err(|problem| format!("the state is damaged: {problem:?}"))?;
        self.kept_nodes = self.runner.state.size();
        Ok(())
    }

    /// A block that most likely stays in the chain: the finalized one, or one far enough
    /// before the head if that one is older.
    fn sure(&self) -> Option<Hash> {
        let least = self.head_header().number.saturating_sub(KEPT_STATES / 2);
        match self.blocks.get(&self.finalized) {
            Some(known) if known.header.number >= least => Some(self.finalized),
            _ => self.at_number(least),
        }
    }

    // Blocks from other nodes.

    /// The block that has to come from other nodes first: the last head that was
    /// chosen, or the oldest one before it that hasn't come.
    pub fn wanted(&self) -> Option<Hash> {
        if !self.ready.is_empty() {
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
        if self.blocks.contains_key(&at) || self.invalid.contains_key(&at) {
            None
        } else {
            Some(at)
        }
    }

    /// Makes a valid block the head until the one that the consensus layer has chosen
    /// is here, if it comes after the head.
    pub fn follow(&mut self, hash: &Hash) {
        if self.is_behind && self.is_before(&self.head, hash) {
            self.set_head(*hash);
        }
    }

    /// Moves the state after a finalized block to the disk, if the last time is long
    /// ago.
    pub fn save(&mut self) -> Result<bool, String> {
        let hash = match self.sure() {
            Some(hash) => hash,
            None => return Ok(false),
        };
        let header = match self.blocks.get(&hash) {
            Some(known) if known.has_state => known.header.clone(),
            _ => return Ok(false),
        };
        if header.number < self.saved + SAVE_EVERY {
            return Ok(false);
        }
        self.runner.state.save(&header.state_root, &header.hash)?;
        self.saved = header.number;
        self.saves.push((header.number, header.hash));
        self.forget_old()?;
        Ok(true)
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
        let number = match self.blocks.get(&choice.head) {
            Some(known) if known.was_run() || self.is_in_chain(&choice.head) => known.header.number,
            _ => {
                self.is_behind = true;
                return Choice::Unknown;
            }
        };
        self.is_behind = false;
        let is_known = |hash: &Hash| *hash == NO_BLOCK || self.is_before(hash, &choice.head);
        if self.chain.get(&number) == Some(&choice.head) {
            if let Some(known) = self.blocks.get(&self.finalized) {
                if number < known.header.number {
                    return Choice::Old;
                }
            }
        }
        if !is_known(&choice.finalized) || !is_known(&choice.safe) {
            return Choice::Refused;
        }
        let returned = self.leaving(&choice.head);
        self.set_head(choice.head);
        let fork = self.fork();
        self.safe = choice.safe;
        self.finalized = choice.finalized;
        for raw in returned {
            if self
                .find_transaction(&transaction_hash(&raw, fork))
                .is_none()
            {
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
            self.pool.clean(header, fork, state);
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
            match self.blocks.get(&at) {
                Some(known) => at = known.header.parent_hash,
                None => return Vec::new(),
            }
        }
        let common = match self.blocks.get(&at) {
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

    pub(crate) fn set_head(&mut self, head: Hash) {
        self.head = head;
        let mut at = head;
        let mut is_first = true;
        // Both from the newest on.
        let (mut added, mut removed) = (Vec::new(), Vec::new());
        while let Some(known) = self.blocks.get(&at) {
            let number = known.header.number;
            if is_first {
                while let Some((last, hash)) = self.chain.last_key_value() {
                    if *last <= number {
                        break;
                    }
                    removed.push(*hash);
                    self.chain.pop_last();
                }
                is_first = false;
            }
            match self.chain.insert(number, at) {
                Some(old) if old == at => break,
                Some(old) => removed.push(old),
                None => (),
            }
            added.push(at);
            at = known.header.parent_hash;
        }
        for block in removed {
            self.events.add(Event::Removed(block));
        }
        while let Some(block) = added.pop() {
            self.events.add(Event::Added(block));
        }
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
        self.jobs.push(Job {
            id,
            parent: self.head,
            wanted,
            spare: None,
            tries: 0,
            built: None,
        });
        id
    }

    /// The block with this name and its blobs. It is made when somebody fetches it,
    /// so that it has the newest transactions.
    pub fn build(&mut self, id: &[u8]) -> Result<Option<&(Built, Sidecar)>, String> {
        let mut at = 0;
        while at < self.jobs.len() && self.jobs[at].id != id {
            at += 1;
        }
        if at == self.jobs.len() {
            return Ok(None);
        }
        if self.jobs[at].built.is_none() {
            let mut made = self.make(at, Wish::Best);
            if made.is_err() && self.jobs[at].spare.is_none() {
                made = self.make(at, Wish::None);
            }
            let job = &mut self.jobs[at];
            job.built = match (made, job.spare.take()) {
                (Ok(made), Some(spare)) if spare.0.fees > made.0.fees => Some(spare),
                (Ok(made), _) => Some(made),
                (Err(_), Some(spare)) => Some(spare),
                (Err(problem), None) => return Err(format!("no block can be made: {problem:?}")),
            };
        }
        Ok(self.jobs[at].built.as_ref())
    }

    /// Makes a block ahead of time, if the consensus layer has asked for one and hasn't
    /// fetched it yet: first one without transactions, and the next time one with them. So
    /// there is always one to give, and the node finds out which transactions are slow. If
    /// the head has changed since, nobody will fetch it. Returns whether there was something
    /// to do.
    pub fn prepare(&mut self) -> bool {
        let Some(job) = self.jobs.last() else {
            return false;
        };
        if job.parent != self.head {
            return false;
        }
        let wish = match &job.spare {
            _ if job.built.is_some() || job.tries >= MOST_PREPARED => return false,
            None => Wish::None,
            Some(_) => Wish::Spare,
        };
        let at = self.jobs.len() - 1;
        let made = self.make(at, wish);
        let job = &mut self.jobs[at];
        job.tries += 1;
        if let Ok(made) = made {
            job.spare = Some(made);
            if wish == Wish::Spare {
                job.tries = MOST_PREPARED;
            }
        }
        true
    }

    /// Makes the block for a job.
    fn make(&mut self, at: usize, wish: Wish) -> Result<(Built, Sidecar), Error> {
        let parent = self.jobs[at].parent;
        if !self.go_to(&parent) {
            return Err(Error::ParentHash);
        }
        let start = Instant::now();
        let mut transactions = Vec::new();
        if wish != Wish::None {
            for raw in self.best_transactions(self.jobs[at].wanted.timestamp) {
                if !self.slow.contains(&keccak256(&raw)) {
                    transactions.push(raw);
                }
            }
        }
        let urgent = match wish {
            Wish::Spare => Arc::clone(&self.urgent),
            _ => Arc::new(AtomicUsize::new(0)),
        };
        let choosing = Choosing {
            time: Some(TimeLimits {
                end: start + Duration::from_millis(CHOOSING_TIME),
                each: self.each_time,
                urgent,
            }),
            ..Choosing::most(OWN_BLOCK_GAS)
        };
        let wanted = &self.jobs[at].wanted;
        let built = self
            .runner
            .build(&self.config, wanted, &transactions, choosing)?;
        for raw in &built.slow {
            if self.slow.len() >= MOST_SLOW {
                self.slow.clear();
            }
            self.slow.insert(keccak256(raw));
        }
        let blobs = self.pool.blobs_of(&built.transactions, built.fork);
        Ok((built, blobs))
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
        let head = self.head;
        if !self.go_to(&head) {
            return Err(String::from("the state after the head isn't there"));
        }
        let Head { header, state, .. } = &mut self.runner;
        let before = self.pool.taken;
        let added = self
            .pool
            .add(&self.config, header, state, raw, are_checked)?;
        if let (Some(hash), true) = (added, self.pool.taken > before) {
            self.events.add(Event::Waits(hash));
            if !self.peers.is_empty() {
                if let Some(name) = self.pool.payload_hash(&hash) {
                    if let Some(whole) = self.pool.find_whole(&name) {
                        let kind = if whole[0] < 0xc0 { whole[0] } else { 0 };
                        self.fresh.push((kind, whole.len(), name));
                    }
                }
            }
        }
        Ok(added)
    }

    /// The type and size of each transaction that has come since the last call, and
    /// what other nodes call it.
    pub fn take_fresh(&mut self) -> Vec<(u8, usize, Hash)> {
        std::mem::take(&mut self.fresh)
    }

    /// Whether blobs have a proof for each cell in the fork of the head.
    pub fn has_cells(&self) -> bool {
        match self.blocks.get(&self.head) {
            Some(known) => wants_cells(known.fork),
            None => false,
        }
    }

    /// A blob by its hash, as its place in the blobs of a transaction.
    pub fn blob(&self, hash: &Hash) -> Option<(&Sidecar, usize)> {
        self.pool.blob(hash, self.has_cells())
    }

    pub fn pooled(&self) -> usize {
        self.pool.len()
    }
}
