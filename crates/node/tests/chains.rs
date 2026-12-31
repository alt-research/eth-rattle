// Blocks of many branches in any order, saves, copies, choices of a head, and restarts in the middle
// of each: whatever has happened, a node with a flat state says the same of each state as a chain
// that never forgets anything and never uses a disk.

#[path = "chains/cuts.rs"]
mod cuts;

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use chain::{Attributes, Choosing, Config, Extras, Head, Header, Made, encode_block};
use engine::{Forkchoice, Payload};
use evm::{Address, Fork, Hash, State};
use hashes::keccak256;
use json::{Json, hex, parse, to_hex};
use rlp::{put_bytes, put_list, put_u64, put_u256};
use trie::Reached;
use u256::U256;

use node::{
    Choice, Copier, DiskView, Filler, Flat, FlatPlace, Forget, Node, Round, Save, Saved, Status,
};

/// How many blocks before the newest one always have their states.
const KEPT: u64 = 256;
/// The states of blocks so far before the head go to the disk.
const SURE: u64 = KEPT / 2;
const NO_BLOCK: Hash = [0; 32];
/// Writes pairs of slots and values. With nothing given, it destroys itself.
const CHILD: &str = "3660065733ff5b5f5b3681106010570\
                     05b803581602001359055604001600856";
/// Makes a `CHILD` with the first word as its salt, and calls it with the rest.
const FACTORY: &str = "602980601f5f395f35905f5ff560203603806020\
                       5f375f5f825f5f865af1006020806009\
                       5f395ff3";
const FACTORY_PLACE: Address = [0xfa; 20];
const WRITER: Address = [0xaa; 20];
const SALTS: u64 = 4;
const SLOTS: u64 = 5;
const SENDERS: u64 = 4;

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }

    fn below(&mut self, count: u64) -> u64 {
        self.next() % count
    }

    fn hash(&mut self) -> Hash {
        keccak256(&self.next().to_be_bytes())
    }
}

fn curve_number(digits: &str) -> U256 {
    U256::from_be_slice(&hex(digits).unwrap())
}

fn sender(key: u64) -> Address {
    let names = [
        "7e5f4552091a69125d5dfcb7b8c2659029395bdf",
        "2b5ad5c4795c026514f8317c7a215e218dccd6cf",
        "6813eb9362372eef6200f3b1dbc3f819671cba69",
        "1eff47bc3a10a45d4b230b5d10e37751fe6aa718",
    ];
    address(&hex(names[key as usize - 1]).unwrap())
}

fn address(bytes: &[u8]) -> Address {
    let mut out = [0; 20];
    out.copy_from_slice(&bytes[bytes.len() - 20..]);
    out
}

/// A transaction of the account of a small private key.
fn sign(key: u64, nonce: u64, to: &Address, value: u64, data: &[u8]) -> Vec<u8> {
    let mut fields = Vec::new();
    for number in [1337, nonce, 1, 5_000_000_000, 6_000_000] {
        put_u64(&mut fields, number);
    }
    put_bytes(&mut fields, to);
    put_u64(&mut fields, value);
    put_bytes(&mut fields, data);
    put_list(&mut fields, &[]);
    let mut message = vec![2];
    put_list(&mut message, &fields);
    // With the nonce 1, which is for tests only.
    let order = curve_number("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
    let r = curve_number("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
    let hash = U256::from_be_slice(&keccak256(&message));
    let s = hash.add_mod(&r.mul_mod(&U256::from_u64(key), &order), &order);
    let other = order.wrapping_sub(&s);
    let (parity, s) = if other < s { (1, other) } else { (0, s) };
    put_u64(&mut fields, parity);
    put_u256(&mut fields, &r);
    put_u256(&mut fields, &s);
    let mut raw = vec![2];
    put_list(&mut raw, &fields);
    raw
}

fn child(salt: u64) -> Address {
    let mut code = hex("60208060095f395ff3").unwrap();
    code.extend(hex(CHILD).unwrap());
    let mut all = vec![0xff];
    all.extend(FACTORY_PLACE);
    all.extend(U256::from_u64(salt).to_be_bytes());
    all.extend(keccak256(&code));
    address(&keccak256(&all))
}

/// The chain begins before Cancun, where a contract can go with all of its storage at any time, or
/// with blocks that have access lists.
fn start(has_lists: bool) -> (Config, Head) {
    let text = include_bytes!("../../../bin/client/tests/genesis-1.json");
    let mut genesis = parse(text).unwrap();
    let mut accounts = vec![
        (
            to_hex(&WRITER),
            format!(r#"{{"balance":"0x0","code":"0x{CHILD}"}}"#),
        ),
        (
            to_hex(&FACTORY_PLACE),
            format!(r#"{{"nonce":"0x1","balance":"0x0","code":"0x{FACTORY}{CHILD}"}}"#),
        ),
    ];
    for key in 1..=SENDERS {
        let account = String::from(r#"{"balance":"0x3635c9adc5dea00000"}"#);
        accounts.push((to_hex(&sender(key)), account));
    }
    if let Json::Object(members) = &mut genesis {
        for (name, value) in members {
            match (name.as_str(), value) {
                ("alloc", Json::Object(all)) => {
                    all.retain(|(name, _)| !accounts.iter().any(|(other, _)| name == other));
                    for (name, account) in &accounts {
                        all.push((name.clone(), parse(account.as_bytes()).unwrap()));
                    }
                }
                ("config", Json::Object(all)) if !has_lists => {
                    let is_later = |name: &str| name.ends_with("Time") && name != "shanghaiTime";
                    all.retain(|(name, _)| !is_later(name) && name != "blobSchedule");
                }
                _ => {}
            }
        }
    }
    genesis::read(&genesis).unwrap()
}

/// All that anybody asks about a state.
fn values(state: &mut State) -> Vec<U256> {
    let mut places = vec![WRITER, FACTORY_PLACE, [0xfe; 20], [0xbb; 20]];
    places.extend((1..=SENDERS).map(sender));
    places.extend((0..SALTS).map(child));
    let mut out = Vec::new();
    for place in &places {
        out.push(state.balance(place));
        out.push(U256::from_u64(state.nonce(place)));
        out.push(U256::from_be_slice(&state.code_hash(place)));
        for slot in 0..SLOTS {
            out.push(state.slot(place, &U256::from_u64(slot)));
        }
    }
    out
}

struct Block {
    parent: usize,
    header: Header,
    payload: Payload,
    values: Vec<U256>,
}

/// Knows all blocks and their states.
struct Chain {
    config: Config,
    head: Head,
    /// The first one has no payload.
    blocks: Vec<Block>,
}

fn payload(header: &Header, fork: Fork, transactions: &[Vec<u8>], list: Vec<u8>) -> Payload {
    let block = encode_block(&header.encode(fork), transactions, Some(&[]));
    Payload {
        hash: keccak256(&header.encode(fork)),
        parent_hash: header.parent_hash,
        number: header.number,
        block: Arc::new(block),
        access_list: list,
        listed: Vec::new(),
        made: Made::default(),
    }
}

impl Chain {
    fn new(has_lists: bool) -> Chain {
        let (config, mut head) = start(has_lists);
        let first = Block {
            parent: 0,
            header: head.header.clone(),
            payload: payload(&head.header, Fork::Shanghai, &[], Vec::new()),
            values: values(&mut head.state),
        };
        Chain {
            config,
            head,
            blocks: vec![first],
        }
    }

    fn number(&self, index: usize) -> u64 {
        self.blocks[index].header.number
    }

    fn hash(&self, index: usize) -> Hash {
        self.blocks[index].header.hash
    }

    fn before(&self, mut index: usize, count: u64) -> usize {
        for _ in 0..count {
            index = self.blocks[index].parent;
        }
        index
    }

    fn go_to(&mut self, index: usize) {
        let header = self.blocks[index].header.clone();
        self.head.hashes.clear();
        let mut at = index;
        while self.head.hashes.len() < 257 {
            self.head.hashes.push((self.number(at), self.hash(at)));
            if at == 0 {
                break;
            }
            at = self.blocks[at].parent;
        }
        self.head.state.go_to(header.state_root);
        self.head.header = header;
    }

    fn transactions(&mut self, random: &mut Random) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut nonces = [0; SENDERS as usize];
        for key in 1..=SENDERS {
            nonces[key as usize - 1] = self.head.state.nonce(&sender(key));
        }
        for _ in 0..random.below(5) {
            let key = 1 + random.below(SENDERS);
            let salt = random.below(SALTS);
            let mut pairs = Vec::new();
            for _ in 0..1 + random.below(3) {
                pairs.extend(U256::from_u64(random.below(SLOTS)).to_be_bytes());
                let value = random.below(3) * random.below(1 << 60);
                pairs.extend(U256::from_u64(value).to_be_bytes());
            }
            let (to, value, data) = match random.below(6) {
                0 => ([0xbb; 20], random.below(100), Vec::new()),
                1 => (WRITER, 0, pairs),
                2 => (child(salt), 0, pairs),
                3 => (child(salt), random.below(2), Vec::new()),
                4 => {
                    let salt = U256::from_u64(salt).to_be_bytes();
                    (FACTORY_PLACE, 0, [&salt[..], &pairs].concat())
                }
                _ => (
                    FACTORY_PLACE,
                    0,
                    U256::from_u64(salt).to_be_bytes().to_vec(),
                ),
            };
            let nonce = &mut nonces[key as usize - 1];
            out.push(sign(key, *nonce, &to, value, &data));
            *nonce += 1;
        }
        out
    }

    /// Makes a block after another one, and returns its index.
    fn add(&mut self, parent: usize, random: &mut Random) -> usize {
        let number = self.number(parent) + 1;
        self.add_at(parent, 1_800_000_000 + 12 * number, number, random)
    }

    fn add_at(&mut self, parent: usize, time: u64, slot: u64, random: &mut Random) -> usize {
        self.go_to(parent);
        let transactions = self.transactions(random);
        let wanted = Attributes {
            timestamp: time,
            prev_randao: random.hash(),
            coinbase: [0xfe; 20],
            withdrawals: Vec::new(),
            parent_beacon_root: NO_BLOCK,
            slot_number: slot,
            gas_limit: 60_000_000,
            listed: Vec::new(),
        };
        let choosing = Choosing {
            has_all: true,
            ..Choosing::most(u64::MAX)
        };
        let made = self
            .head
            .build(&self.config, &wanted, &transactions, choosing);
        let made = made.unwrap();
        let payload = payload(
            &made.header,
            made.fork,
            &made.transactions,
            made.access_list.clone(),
        );
        let extras = Extras {
            access_list: &payload.access_list,
            ..Extras::default()
        };
        self.go_to(parent);
        self.head
            .advance(&self.config, &payload.block, extras)
            .unwrap();
        self.blocks.push(Block {
            parent,
            header: self.head.header.clone(),
            payload,
            values: values(&mut self.head.state),
        });
        self.blocks.len() - 1
    }

    /// The same block with something wrong that only shows at its end.
    fn spoil(&self, index: usize, random: &mut Random) -> Payload {
        let block = &self.blocks[index];
        let body = chain::decode_block(&block.payload.block).unwrap();
        let mut header = block.header.clone();
        match random.below(2) {
            0 => header.state_root = random.hash(),
            _ => header.gas_used += 1,
        }
        let fork = self.fork_of(&block.header);
        let transactions: Vec<Vec<u8>> = body.transactions.iter().map(|raw| raw.to_vec()).collect();
        let list = block.payload.access_list.clone();
        payload(&header, fork, &transactions, list)
    }

    fn fork_of(&self, header: &Header) -> Fork {
        self.config.rules_at(header.timestamp).unwrap().fork
    }
}

/// How far somebody has come with a save, or a copy.
enum Under {
    Nothing,
    Save(Box<Save>),
    Saved(Box<Saved>),
    Forget(Forget),
    Reached(Reached),
}

struct Tester {
    random: Random,
    chain: Chain,
    node: Option<Node>,
    folder: String,
    turn: usize,
    known: BTreeSet<usize>,
    /// Blocks that the node hasn't been given yet.
    held: Vec<usize>,
    head: usize,
    finalized: usize,
    under: Under,
    copier: Option<Copier>,
    /// Somebody who makes a flat state while blocks go on, and what is left to read.
    filler: Option<(Filler, Vec<DiskView>)>,
    /// The flat state after the last turn, which says why it is off.
    flat: Option<Arc<Flat>>,
    counts: [usize; 8],
}

fn open(folder: &str, has_lists: bool) -> Node {
    let (config, first) = start(has_lists);
    let (mut node, order) = Node::open(config, first, folder).unwrap();
    node.saves_apart = false;
    // Most codes have to come back from the disk again and again.
    node.limit_codes(2000);
    node.use_flat(FlatPlace {
        folder: format!("{folder}/flat"),
        secret: *b"any sixteen byte",
        least: 0,
    });
    for hash in order {
        node.restore(&hash).unwrap();
    }
    node.saves_apart = true;
    let problems = node.take_problems();
    assert!(problems.is_empty(), "{problems:?}");
    node
}

fn copy_folder(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let place = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_folder(&entry.path(), &place);
        } else {
            std::fs::copy(entry.path(), place).unwrap();
        }
    }
}

fn test_dir(seed: u64, has_lists: bool, pid: u32) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("eth-rattle-random-{seed}-{has_lists}-{pid}"))
}

impl Tester {
    fn new(seed: u64, has_lists: bool) -> Tester {
        let folder = test_dir(seed, has_lists, std::process::id());
        let _ = std::fs::remove_dir_all(&folder);
        let folder = String::from(folder.to_str().unwrap());
        Tester {
            random: Random(seed),
            chain: Chain::new(has_lists),
            node: Some(open(&format!("{folder}/0"), has_lists)),
            folder,
            turn: 0,
            known: BTreeSet::from([0]),
            held: Vec::new(),
            head: 0,
            finalized: 0,
            under: Under::Nothing,
            copier: None,
            filler: None,
            flat: None,
            counts: [0; 8],
        }
    }

    fn node(&mut self) -> &mut Node {
        self.node.as_mut().unwrap()
    }

    fn insert(&mut self, index: usize) -> Status {
        let payload = self.chain.blocks[index].payload.clone();
        let status = self.node().insert(payload);
        let is_fine = matches!(status, Status::Valid | Status::Waiting);
        assert!(is_fine, "block {index}: {status:?}");
        if status == Status::Valid {
            self.known.insert(index);
        }
        status
    }

    fn step(&mut self) {
        while let Some((number, _, status)) = self.node().step() {
            let is_fine = matches!(status, Status::Valid | Status::Waiting);
            assert!(is_fine, "block {number}: {status:?}");
        }
    }

    /// The consensus layer gives the node all blocks up to this one, and says that it is the head.
    fn follow(&mut self, head: usize) {
        for _ in 0..5 {
            let mut way = Vec::new();
            let mut at = head;
            while at != 0 && !self.known.contains(&at) {
                way.push(at);
                at = self.chain.blocks[at].parent;
            }
            while let Some(index) = way.pop() {
                self.insert(index);
                self.step();
            }
            let finalized = match self.finalized {
                0 => NO_BLOCK,
                index => self.chain.hash(index),
            };
            let choice = Forkchoice {
                head: self.chain.hash(head),
                safe: finalized,
                finalized,
            };
            let taken = self.node().choose(&choice);
            assert!(taken != Choice::Refused, "{taken:?}");
            self.step();
            let hash = self.chain.hash(head);
            let is_there = self.node().state(&hash).is_some();
            if taken == Choice::Taken && is_there {
                self.head = head;
                assert_eq!(self.node().head, hash);
                self.check(head);
                return;
            }
        }
        panic!(
            "block {head} with number {} doesn't become the head after {}, saved {}",
            self.chain.number(head),
            self.chain.number(self.head),
            self.node().saved()
        );
    }

    fn check(&mut self, index: usize) {
        let hash = self.chain.hash(index);
        let Some(state) = self.node.as_mut().unwrap().state(&hash) else {
            return;
        };
        assert!(values(state) == self.chain.blocks[index].values, "{index}");
        self.counts[0] += 1;
    }

    /// What a save or a copy does next, as the threads of the client would.
    fn go_on(&mut self) {
        self.under = match std::mem::replace(&mut self.under, Under::Nothing) {
            Under::Nothing => match self.node().start_save().unwrap() {
                Some(save) => Under::Save(Box::new(save)),
                None => Under::Nothing,
            },
            Under::Save(save) => Under::Saved(Box::new(save.run())),
            Under::Saved(saved) => {
                self.counts[1] += 1;
                match self.node().end_save_apart(*saved).unwrap() {
                    Some(forget) => Under::Forget(forget),
                    None => Under::Nothing,
                }
            }
            Under::Forget(forget) => Under::Reached(forget.run().unwrap()),
            Under::Reached(reached) => {
                self.node().end_forget(Ok(reached)).unwrap();
                Under::Nothing
            }
        };
    }

    /// Goes on with a new flat state.
    fn fill(&mut self) {
        if self.filler.is_none() {
            self.filler = self.node().take_filler(1);
        } else if let Some((filler, mut views)) = self.filler.take() {
            if let Some(view) = views.pop() {
                filler.work(view);
                self.filler = Some((filler, views));
            } else {
                filler.finish().unwrap();
                self.counts[6] += 1;
            }
        }
    }

    /// Does the next round of a copy. Somebody may do something else before its end.
    fn copy(&mut self, is_alone: bool) {
        // The client does this in its first second. The new files don't have that state.
        if self.filler.is_none() {
            self.filler = self.node().take_filler(1);
        }
        if self.copier.is_none() {
            self.node().want_copy();
            self.copier = self.node().start_copy().unwrap();
        }
        let Some(copier) = self.copier.take() else {
            return;
        };
        if self.node().is_saving() {
            self.copier = Some(copier);
            return;
        }
        let round = match self.node().next_round(&copier, 2) {
            Ok(round) => round,
            Err(problem) => return self.give_up(&copier, &problem),
        };
        match round {
            Round::Copy(views) => {
                std::thread::scope(|scope| {
                    for view in &views {
                        scope.spawn(|| copier.work(view));
                    }
                });
                copier.end_round().unwrap();
                self.copier = Some(copier);
            }
            Round::Finish(newest) => {
                let moving = self.node().start_moving();
                let mut prepared = copier.prepare(moving).unwrap();
                copier.finish(&newest).unwrap();
                if !is_alone && self.random.below(4) == 0 {
                    self.restart();
                    return;
                }
                if !is_alone && self.random.below(2) == 0 {
                    self.extend();
                }
                match self.node().use_copy_apart(&copier, &mut prepared) {
                    Ok(old) => old.remove(),
                    Err(problem) => return self.give_up(&copier, &problem),
                }
                self.node().end_copy();
                self.counts[2] += 1;
            }
        }
    }

    fn give_up(&mut self, copier: &Copier, problem: &str) {
        assert!(problem.contains("no saved state"), "{problem}");
        self.node().end_copy();
        copier.remove();
    }

    /// The node ends at once, or is only killed. The next one has what is on the disk.
    fn restart(&mut self) {
        self.under = Under::Nothing;
        self.copier = None;
        self.filler = None;
        self.flat = None;
        let from = format!("{}/{}", self.folder, self.turn);
        let has_lists = self.chain.blocks[0].header.number == 0 && self.has_lists();
        if self.random.below(2) == 0 {
            self.turn += 1;
            let to = format!("{}/{}", self.folder, self.turn);
            copy_folder(Path::new(&from), Path::new(&to));
            self.node = None;
            std::fs::remove_dir_all(&from).unwrap();
        } else {
            self.node = None;
        }
        let folder = format!("{}/{}", self.folder, self.turn);
        if self.random.below(4) == 0 {
            let _ = std::fs::remove_dir_all(format!("{folder}/flat"));
        }
        self.node = Some(open(&folder, has_lists));
        let mut known = std::mem::take(&mut self.known);
        known.retain(|index| {
            let hash = self.chain.hash(*index);
            self.node.as_ref().unwrap().block(&hash).is_some()
        });
        known.insert(0);
        self.known = known;
        self.counts[3] += 1;
    }

    fn has_lists(&self) -> bool {
        self.chain.config.rules_at(1_800_000_000).unwrap().fork >= Fork::Amsterdam
    }

    /// How many blocks can leave the chain. A flat state doesn't go back to before a saved one.
    fn room(&mut self) -> u64 {
        let least = std::cmp::max(self.chain.number(self.finalized), self.node().saved());
        self.chain.number(self.head).saturating_sub(least)
    }

    /// Some more blocks after the head, or a little before it.
    fn extend(&mut self) {
        let room = self.room();
        let depth = match self.random.below(100) {
            0 => self.random.below(SURE - 8),
            1..=15 => self.random.below(4),
            _ => 0,
        };
        let mut new = self.chain.before(self.head, std::cmp::min(depth, room));
        for _ in 0..1 + self.random.below(8) {
            new = self.chain.add(new, &mut self.random);
            if self.random.below(4) > 0 {
                self.follow(new);
            }
        }
        self.follow(new);
    }

    fn turn(&mut self) {
        match self.random.below(100) {
            0..40 => self.extend(),
            // A branch of which the node hears later, and from its end on.
            40..45 => {
                let depth = std::cmp::min(self.random.below(12), self.room());
                let mut at = self.chain.before(self.head, depth);
                for _ in 0..1 + self.random.below(12) {
                    at = self.chain.add(at, &mut self.random);
                    self.held.push(at);
                }
            }
            45..60 => {
                if !self.held.is_empty() {
                    let place = self.random.below(self.held.len() as u64) as usize;
                    let index = self.held.swap_remove(place);
                    let status = self.insert(index);
                    if status == Status::Waiting && self.random.below(2) == 0 {
                        self.held.push(index);
                    }
                }
            }
            60..63 => self.fill(),
            63..65 => {
                let new = self.chain.add(self.head, &mut self.random);
                let wrong = self.chain.spoil(new, &mut self.random);
                let status = self.node().insert(wrong.clone());
                assert!(matches!(status, Status::Invalid { .. }), "{status:?}");
                let mut later = self.chain.blocks[new].payload.clone();
                later.parent_hash = wrong.hash;
                later.hash = self.random.hash();
                let status = self.node().insert(later);
                assert!(matches!(status, Status::Invalid { .. }), "{status:?}");
                let choice = Forkchoice {
                    head: wrong.hash,
                    safe: NO_BLOCK,
                    finalized: NO_BLOCK,
                };
                let taken = self.node().choose(&choice);
                assert!(matches!(taken, Choice::Invalid(_)), "{taken:?}");
                self.counts[4] += 1;
            }
            65..68 => self.step(),
            68..80 => {
                for _ in 0..1 + self.random.below(5) {
                    self.go_on();
                }
            }
            80..84 => {
                if let Some(flat) = self.node().flat() {
                    if flat.apply().unwrap() {
                        self.counts[5] += 1;
                    }
                }
            }
            84..87 => self.copy(false),
            87..90 => {
                self.node().settle();
                self.node().prepare();
                if let Some(merge) = self.node().start_merge() {
                    let result = merge.run();
                    if !self.node().is_saving() {
                        self.node().end_merge(merge, result).unwrap();
                    }
                }
            }
            90..92 => {
                let room = self.chain.number(self.head) - self.chain.number(self.finalized);
                let least = std::cmp::min(room, self.random.below(2 * SURE));
                self.finalized = self.chain.before(self.head, least);
                let head = self.head;
                self.follow(head);
            }
            92..99 => {
                for _ in 0..4 {
                    let depth = self.random.below(KEPT + 8);
                    let depth = std::cmp::min(depth, self.chain.number(self.head));
                    let index = self.chain.before(self.head, depth);
                    self.check(index);
                    let (number, hash) = (self.chain.number(index), self.chain.hash(index));
                    assert_eq!(self.node().at_number(number), Some(hash));
                }
            }
            _ => {
                self.restart();
                let head = self.head;
                self.follow(head);
            }
        }
        // The branch of a held block may have become too old meanwhile.
        let mut problems = self.node().take_problems();
        problems.retain(|problem| !problem.ends_with("the states there are gone"));
        assert!(problems.is_empty(), "{problems:?}");
        let flat = self.node().flat();
        let reason = self
            .flat
            .as_ref()
            .and_then(|flat| flat.reason())
            .map(String::from);
        assert!(flat.is_some(), "{reason:?}, {}", self.about());
        self.flat = flat;
    }

    fn about(&mut self) -> String {
        format!(
            "{} blocks, head {}, finalized {}, saved {}, {:?}",
            self.chain.blocks.len(),
            self.chain.number(self.head),
            self.chain.number(self.finalized),
            self.node().saved(),
            self.counts
        )
    }
}

impl Drop for Tester {
    fn drop(&mut self) {
        self.node = None;
        if !std::thread::panicking() {
            let _ = std::fs::remove_dir_all(&self.folder);
        }
    }
}

fn run(seed: u64, has_lists: bool, turns: usize) {
    let mut tester = Tester::new(seed, has_lists);
    for _ in 0..turns {
        tester.turn();
    }
    println!("seed {seed}: {}", tester.about());
}

/// Without another thread, a node saves the states itself.
fn alone(name: u64) -> Tester {
    let mut tester = Tester::new(name, false);
    tester.node().saves_apart = false;
    tester
}

impl Tester {
    /// Adds so many blocks after another one, of which each becomes the head. Returns the last.
    fn grow(&mut self, parent: usize, count: u64) -> usize {
        let mut last = parent;
        for _ in 0..count {
            last = self.chain.add(last, &mut self.random);
            self.follow(last);
        }
        last
    }

    fn copy_all(&mut self) {
        self.copy(true);
        while self.copier.is_some() {
            self.copy(true);
        }
        assert_eq!(self.counts[2], 1);
    }
}

/// While nothing is finalized, the chain can change from any block on. States that are older than
/// those in memory are still on the disk.
#[test]
fn the_chain_changes_far_before_the_head() {
    let mut tester = alone(1001);
    let ours = tester.grow(0, 5 * KEPT / 2);
    let start = tester.chain.before(ours, 3 * KEPT / 2);
    let theirs = tester.grow(start, 3);
    tester.follow(ours);
    // The same after a restart, for which the last saved state is much newer.
    tester.follow(theirs);
    tester.restart();
    tester.follow(ours);
    tester.restart();
    tester.follow(theirs);
}

/// A copy keeps all states from which the chain may still change.
#[test]
fn the_chain_changes_after_a_copy() {
    let mut tester = alone(1002);
    let ours = tester.grow(0, 2 * KEPT);
    let start = tester.chain.before(ours, KEPT - 20);
    tester.copy_all();
    tester.check(start);
    assert!(tester.node().oldest_state() <= KEPT);
    tester.grow(start, 3);
}

/// The last saved state is one of a chain that isn't the node's any more.
#[test]
fn a_copy_keeps_the_state_after_the_head() {
    let mut tester = alone(1003);
    let start = tester.grow(0, 10);
    let ours = tester.grow(start, 3 * KEPT / 4);
    let theirs = tester.grow(start, KEPT);
    assert_eq!(tester.node().saved(), SURE);
    tester.follow(ours);
    tester.copy_all();
    tester.grow(ours, 3);
    tester.follow(theirs);
}

/// After a restart, all saved states that the node knows of can be those of another chain.
#[test]
fn a_copy_waits_for_a_state_of_the_chain() {
    let mut tester = alone(1004);
    let start = tester.grow(0, 10);
    let theirs = tester.grow(start, 2 * KEPT);
    tester.restart();
    tester.node().saves_apart = false;
    let saved = tester.node().saved();
    let ours = tester.grow(start, KEPT);
    assert_eq!(tester.node().saved(), saved);
    tester.copy(true);
    while tester.copier.is_some() {
        tester.copy(true);
    }
    let ours = tester.grow(ours, 3);
    tester.follow(theirs);
    let ours = tester.grow(ours, 2 * KEPT);
    assert!(tester.node().saved() > saved);
    tester.copy_all();
    tester.grow(ours, 3);
}

/// Nothing says more of the time and the slot of a block than that they come after the last ones.
#[test]
fn time_can_end() {
    let mut tester = Tester::new(1004, true);
    let last = u64::MAX;
    let first = tester
        .chain
        .add_at(0, last - 1, last - 1, &mut tester.random);
    let second = tester.chain.add_at(first, last, last, &mut tester.random);
    for block in [first, second] {
        tester.follow(block);
        let nonce = {
            let hash = tester.chain.hash(block);
            tester.node().state(&hash).unwrap().nonce(&sender(1))
        };
        let raw = sign(1, nonce, &[0xbb; 20], 1, &[]);
        let _ = tester.node().add_transaction(raw);
        assert_eq!(tester.node().pooled(), 1);
        tester.node().list();
        if let Some(rehearsal) = tester.node().start_rehearsal() {
            let rehearsed = rehearsal.run();
            tester.node().end_rehearsal(rehearsed);
        }
    }
}

/// Old blocks come from the index again when one of them becomes the head. If they can't, nobody
/// may hear that it is the head.
#[test]
fn says_that_an_old_block_isnt_the_head() {
    let mut tester = alone(1005);
    let last = tester.grow(0, 1400);
    let block = &tester.chain.blocks[20];
    let header = block.header.encode(Fork::Shanghai);
    let path = format!("{}/0/blocks/index", tester.folder);
    let good = std::fs::read(&path).unwrap();
    let place = good.windows(header.len()).position(|part| part == header);
    let mut bad = good.clone();
    bad[place.unwrap() + 100] ^= 1;
    std::fs::write(&path, &bad).unwrap();
    let hash = |index: usize| tester.chain.hash(index);
    let choice = |index: usize| Forkchoice {
        head: hash(index),
        safe: NO_BLOCK,
        finalized: hash(index),
    };
    let (old, new) = (choice(10), choice(last));
    let node = tester.node.as_mut().unwrap();
    assert_eq!(node.choose(&old), Choice::Unknown);
    assert_eq!((node.head, node.finalized), (new.head, NO_BLOCK));
    assert_eq!(node.take_problems().len(), 1);
    std::fs::write(&path, &good).unwrap();
    assert_eq!(node.choose(&old), Choice::Taken);
    assert_eq!((node.head, node.finalized), (old.head, old.head));
    assert_eq!(node.choose(&new), Choice::Taken);
}

fn from_environment(name: &str, usual: u64) -> u64 {
    let value = std::env::var(name).ok();
    value.map_or(usual, |value| value.parse().unwrap())
}

#[test]
fn a_node_knows_what_a_chain_without_a_disk_knows() {
    let first = from_environment("FIRST_SEED", 1);
    for seed in first..first + from_environment("SEEDS", 1) {
        for has_lists in [false, true] {
            run(seed, has_lists, from_environment("TURNS", 400) as usize);
        }
    }
}

/// The same height on two forks is not enough to recover the chosen head.
/// A refused request can go ahead when the original branch returns.
#[test]
fn a_saved_sibling_does_not_cover_the_head() {
    let mut tester = alone(1015);
    let common = tester.grow(0, 10);
    let old = tester.grow(common, 2 * KEPT);
    tester.restart();
    let saved = tester.node().saved();
    tester.grow(common, saved - 10);
    assert_eq!(tester.node().head_header().number, saved);
    assert!(tester.node().want_copy());
    assert!(tester.node().start_copy().unwrap().is_none());
    tester.follow(old);
    tester.copy_all();
    tester.restart();
    tester.follow(old);
    tester.grow(old, 2);
}

/// Each save arrives after the previous workers finish. The window
/// eventually loses its oldest entry, but must still gain every new one.
#[test]
fn copy_catches_new_saves_in_successive_rounds() {
    let mut t = alone(1016);
    let mut head = t.grow(0, KEPT);
    t.copy(true);
    assert!(t.copier.is_some());
    for _ in 0..3 {
        let previous = t.node().saved();
        head = t.grow(head, SURE / 2);
        assert!(t.node().saved() > previous);
        t.copy(true);
        assert!(t.copier.is_some());
        assert_eq!(t.counts[2], 0);
    }
    let newest = t.node().saved();
    t.copy(true);
    assert!(t.copier.is_none());
    assert_eq!(t.counts[2], 1);
    let path = format!("{}/{}/tries", t.folder, t.turn);
    let hash = t.node().at_number(newest).unwrap();
    assert_eq!(disk::Disk::label(&path).unwrap(), Some(hash.to_vec()));
    // Restoring later blocks can itself advance the save mark.
    t.restart();
    assert!(t.node().saved() >= newest);
    t.follow(head);
    t.grow(head, 2);
}

/// Stop just before publishing the new disk head, after the work that
/// can run without exclusive access to the node.
fn pending_copy(t: &mut Tester) -> (Copier, Hash, evm::Prepared) {
    let _ = t.node().take_filler(1);
    assert!(t.node().want_copy());
    let copier = t.node().start_copy().unwrap().unwrap();
    loop {
        match t.node().next_round(&copier, 1).unwrap() {
            Round::Copy(views) => {
                copier.work(&views[0]);
                copier.end_round().unwrap();
            }
            Round::Finish(label) => {
                let prepared = copier.prepare(t.node().start_moving()).unwrap();
                return (copier, label, prepared);
            }
        }
    }
}

#[test]
fn reorg_before_publication() {
    let mut t = alone(1017);
    let common = t.grow(0, 10);
    let old = t.grow(common, 2 * KEPT);
    t.restart();
    t.follow(old);
    let (copier, label, mut prepared) = pending_copy(&mut t);
    let path = format!("{}/{}/tries/head", t.folder, t.turn);
    let before = std::fs::read(&path).unwrap();
    t.grow(common, KEPT);
    assert!(!t.node().save().unwrap());
    assert!(
        t.node()
            .finish_copy(&copier, &label, &mut prepared)
            .is_err()
    );
    assert_eq!(std::fs::read(&path).unwrap(), before);
    t.node().end_copy();
    copier.remove();
    assert!(!t.node().is_saving());
    t.follow(old);
    t.restart();
    t.follow(old);
    t.grow(old, 1);
}

#[test]
fn failed_publication_can_retry() {
    let mut t = alone(1018);
    let head = t.grow(0, KEPT);
    let path = format!("{}/{}/tries/head", t.folder, t.turn);
    let before = std::fs::read(&path).unwrap();
    let (copier, label, mut prepared) = pending_copy(&mut t);
    let mut wrong = label;
    wrong[31] ^= 1;
    assert!(
        t.node()
            .finish_copy(&copier, &wrong, &mut prepared)
            .is_err()
    );
    assert_eq!(std::fs::read(&path).unwrap(), before);
    // Fail the temporary head creation, before the atomic rename.
    let temporary = format!("{path}.new");
    std::fs::create_dir(&temporary).unwrap();
    assert!(
        t.node()
            .finish_copy(&copier, &label, &mut prepared)
            .is_err()
    );
    std::fs::remove_dir(&temporary).unwrap();
    t.node().end_copy();
    copier.remove();
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert!(!t.node().is_saving());
    let (copier, label, mut prepared) = pending_copy(&mut t);
    let old = t
        .node()
        .finish_copy(&copier, &label, &mut prepared)
        .unwrap();
    t.node().end_copy();
    old.remove();
    assert_ne!(std::fs::read(&path).unwrap(), before);
    t.restart();
    t.follow(head);
    t.grow(head, 1);
}

/// Supply a complete trie from the reference chain on a separate disk. Its
/// nodes arrive in the same bottom-up order as in the network healer.
fn fill_recovery(t: &mut Tester, repair: &mut node::Recovery) {
    let mut healer = node::Healer::new(node::Part::Accounts, repair.root());
    while !healer.is_done() {
        let batch = healer.take(32);
        let found = repair.has(&batch).unwrap();
        for (item, there) in batch.into_iter().zip(found) {
            if there {
                healer.has(&item);
            } else {
                let state = &mut t.chain.head.state;
                let raw = match item.part {
                    node::Part::Code => state.find_code(&item.hash).unwrap(),
                    _ => state.nodes().read(&item.hash).unwrap(),
                };
                assert_eq!(keccak256(&raw), item.hash);
                healer.add(item, raw).unwrap();
            }
        }
        let (nodes, codes) = healer.complete();
        repair.put(&nodes, &codes).unwrap();
    }
}

#[test]
fn recovery_rechecks_the_head_and_rolls_back_on_failure() {
    let mut t = alone(1019);
    let common = t.grow(0, 10);
    let old = t.grow(common, 2 * KEPT);
    t.restart();
    let saved = t.node().saved();
    let sibling = t.grow(common, saved - 10);
    let folder = format!("{}/reference", t.folder);
    let root = t.chain.blocks[sibling].header.state_root;
    t.chain
        .head
        .state
        .set_disk(disk::Disk::open(&folder).unwrap().0);
    t.chain.head.state.save(&root, b"reference").unwrap();
    t.follow(old);
    t.copy_all();
    t.restart();
    t.follow(old);
    let hash = t.chain.hash(sibling);
    let select = Forkchoice {
        head: hash,
        safe: NO_BLOCK,
        finalized: NO_BLOCK,
    };
    let path = format!("{}/{}/tries/head", t.folder, t.turn);
    let before = std::fs::read(&path).unwrap();
    for attempt in 0..4 {
        assert_eq!(t.node().choose(&select), Choice::Taken);
        assert_eq!(t.node().missing_head(), Some(hash));
        let mut repair = t.node().start_recovery().unwrap().unwrap();
        assert!(t.node().start_recovery().unwrap().is_none());
        assert!(t.node().start_save().unwrap().is_none());
        let root = repair.root();
        if attempt != 0 {
            fill_recovery(&mut t, &mut repair);
        }
        assert!(t.node().view().unwrap().find(&root).unwrap().is_none());
        match attempt {
            0 => assert!(!t.node().end_recovery(repair, false).unwrap()),
            1 => {
                t.follow(old);
                assert!(!t.node().end_recovery(repair, true).unwrap());
            }
            2 => {
                let temporary = format!("{path}.new");
                std::fs::create_dir(&temporary).unwrap();
                assert!(t.node().end_recovery(repair, true).is_err());
                std::fs::remove_dir(&temporary).unwrap();
            }
            _ => {
                assert!(t.node().end_recovery(repair, true).unwrap());
                break;
            }
        }
        assert!(!t.node().is_saving());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(t.node().view().unwrap().find(&root).unwrap().is_none());
    }
    assert!(!t.node().is_saving());
    assert!(t.node().missing_head().is_none());
    t.follow(sibling);
    t.restart();
    t.follow(sibling);
    t.grow(sibling, 2);
}
