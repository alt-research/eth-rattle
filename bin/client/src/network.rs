// The connections to other execution clients: calling them and being called,
// answering their questions, passing transactions on, and getting the blocks that
// the consensus client wants and this node doesn't have.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::thread::{self, Thread};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chain::{Config, Header, Made, decode_block, encode_block};
use engine::Payload;
use hashes::keccak256;
use json::to_hex;
use node::{Forks, Neighbor, Node, Offer, Status as BlockStatus, has_right_proofs};
use p2p::eth::{self, Agreed, Body, ForkId, HeaderRequest, Hello, Start, Status};
use p2p::snap::{self, AccountRequest, NodeRequest, SlotRequest};
use p2p::{FRAME_START, Key, MOST_HANDSHAKE, MOST_MESSAGE, Opening, PublicKey, Random, Record};

use crate::announced::{Announced, Source};
use crate::serve::Turns;
use crate::{Shared, serve, sync, tell};

type Hash = [u8; 32];

/// How many other nodes this one calls itself, and how many calls it takes, besides those
/// that the user has named. Whoever calls can't take the places of the others.
const MOST_CALLED: usize = 25;
const MOST_TAKEN: usize = 25;
/// How many of those may be nodes that don't say that they are in the newest fork. They may
/// be behind, or never have heard of it.
const MOST_OLD: usize = 5;
/// After how many seconds a node is called again that had enough others.
const FULL_WAIT: u64 = 40;
/// How many it knows to call.
const MOST_CONTACTS: usize = 1000;
/// How many of the known ones, of those that have called, and of new calls may be from the
/// same network, as in geth. Whoever has one address there mostly has others too.
pub const MOST_BESIDE: usize = 10;
/// How many seconds another node has for a message of its own, for everything up to its
/// status, and to take one from here.
const PATIENCE: u64 = 60;
const START_TIME: u64 = 10;
const SEND_TIME: u64 = 20;
/// For how many milliseconds new transactions are collected after some have been announced.
const TOGETHER: u64 = 50;
const PING_SECONDS: u64 = 15;
/// How often other nodes are noted for the next start, and how many.
const NOTE_SECONDS: u64 = 3;
const MOST_NAMES: usize = 200;
/// How long an answer may take, in milliseconds.
const ANSWER_TIME: u64 = 15_000;
/// How many seconds have to be between two calls from one address, as in geth.
const CALL_AGAIN: u64 = 30;
/// How many calls are taken in that time, and how many connections there can be that others
/// have started.
const MOST_RECENT: usize = 1000;
const MOST_OPEN: usize = 100;
/// After so many bad or missing answers a node has to go.
const MOST_TROUBLE: usize = 3;

/// For how many milliseconds a request for parts of states waits for those of others.
const MOST_TURN: u64 = 1_000;
/// When more than a quarter of so many transactions of a node were refused, it takes a pause
/// of so many milliseconds until the next ones are looked at, as in geth. Finding out who has
/// signed one costs far more than making one up.
const CHECKED_AT_ONCE: usize = 128;
const REFUSED_PAUSE: u64 = 200;

/// The most that goes into one answer.
const MOST_HEADERS: u64 = 1024;
const MOST_ITEMS: usize = 1024;
/// By how many bytes a transaction may be longer or shorter than announced, as in geth.
const MOST_WRONG_SIZE: usize = 8;
const MOST_ANSWER: usize = 2 << 20;
/// When so much waits to be sent to a node, it gets no more answers until it has taken
/// some, and at the second number nothing more at all.
const MUCH_WAITING: usize = 1 << 20;
const MOST_WAITING: usize = 4 << 20;

/// How many headers, and the blocks of how many, are asked for at once.
const HEADERS_AT_ONCE: u64 = 512;
const BODIES_AT_ONCE: usize = 64;
/// How many of those groups are on their way or wait to be run.
const MOST_GROUPS: usize = 16;
const FETCHERS: usize = 8;
/// For how many seconds a node isn't asked for a block that it didn't have.
const REST: u64 = 5;
/// By how many blocks a node may be ahead of what it says. It tells others only now and
/// then.
const UNTOLD: u64 = 64;
/// With fewer items than this, an answer doesn't show how fast a node is.
const LEAST_SHOWN: u64 = 16;
/// After so many milliseconds without an answer, another node is asked if it would be
/// faster, or if nobody knows yet how fast it is.
const SLOW: u64 = 2_000;
const SLOW_IF_NEW: u64 = 3_000;
/// For how many seconds no block may come until all of them are asked for again.
const MOST_IDLE: u64 = 120;
/// How many transactions of others are remembered for each of them.
const MOST_REMEMBERED: usize = 20_000;

// Why a connection ends.
const WRONG: u64 = 2;
const USELESS: u64 = 3;
const TOO_MANY: u64 = 4;
const ALREADY: u64 = 5;

/// What this node sends on a connection.
struct Line {
    stream: TcpStream,
    sender: p2p::Sender,
}

/// Messages that wait to be sent, each with its number. Only the node's own thread sends
/// them, so nobody else has to wait for a node that reads slowly.
#[derive(Default)]
struct Outbox {
    messages: VecDeque<(u64, Vec<u8>)>,
    /// How many bytes they have, with the one that is being sent.
    size: usize,
}

/// What a node is asked for when blocks are missing.
#[derive(Clone, Copy, PartialEq, Eq)]
enum What {
    Headers,
    Bodies,
}

/// How well a node gives them.
#[derive(Clone, Copy, Default)]
struct Pace {
    /// How many questions it has.
    asked: u64,
    /// About how many microseconds it needs for one item. Zero if nobody knows.
    cost: u64,
    /// The first block that it didn't have, and when that was. It has no later one either.
    lacked: Option<(u64, Instant)>,
}

struct Pending {
    proof: bool,
    answer: Option<Vec<u8>>,
}

pub struct Peer {
    pub key: PublicKey,
    name: String,
    agreed: Agreed,
    handshake_fork: ForkId,
    /// The connection, for ending it.
    stream: TcpStream,
    outbox: Mutex<Outbox>,
    /// The thread that sends what is in there.
    writer: Mutex<Option<Thread>>,
    /// The numbers of its oldest and its newest block, as it says itself.
    range: Mutex<(u64, u64)>,
    paces: Mutex<[Pace; 2]>,
    /// The requests that wait for an answer, and the answers that have come.
    answers: Mutex<BTreeMap<u64, Pending>>,
    trouble: AtomicUsize,
    is_gone: AtomicBool,
    needs_pool: AtomicBool,
    was_called: bool,
    address: SocketAddr,
    own_address: SocketAddr,
    /// Transactions that it has.
    has: Mutex<BTreeSet<Hash>>,
    /// When it last got a frame transaction with blobs.
    given: Mutex<Option<Instant>>,
}

/// Another node that this one can call.
pub struct Contact {
    key: PublicKey,
    address: SocketAddr,
    /// Whether the user has named it, so that it is never forgotten.
    is_fixed: bool,
    /// Whether it may be in the newest fork.
    is_new: bool,
    /// When the next call may be.
    next: Instant,
    failures: u32,
    is_called: bool,
}

pub struct Network {
    pub key: Key,
    port: u64,
    config: Config,
    first: Hash,
    forks: Forks,
    random: Mutex<Random>,
    peers: Mutex<Vec<Arc<Peer>>>,
    contacts: Mutex<Vec<Contact>>,
    next_request: AtomicUsize,
    /// Transactions that others have and this node wants.
    announced: Mutex<Announced>,
    /// Nodes that left when they got a frame transaction with blobs. EIP-8141 has them,
    /// but not every client can read them yet.
    picky: Mutex<BTreeSet<PublicKey>>,
    /// Parts of states go to one other node at a time.
    serving: Mutex<()>,
    /// Whether a new node gets a state from the others.
    is_snap: bool,
    /// How many blocks before that state it gets too.
    history: usize,
}

/// Another thread that has died holding this ends the program.
pub fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(_) => std::process::exit(1),
    }
}

/// The same, but gives up after so many milliseconds.
fn lock_within<T>(mutex: &Mutex<T>, milliseconds: u64) -> Option<MutexGuard<'_, T>> {
    let start = Instant::now();
    loop {
        match mutex.try_lock() {
            Ok(guard) => return Some(guard),
            Err(TryLockError::Poisoned(_)) => std::process::exit(1),
            Err(TryLockError::WouldBlock) => (),
        }
        if start.elapsed().as_millis() as u64 >= milliseconds {
            return None;
        }
        pause(2);
    }
}

/// Whether an address is in the same computer or network, and only known there.
pub fn is_near(address: &IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(address) => {
            let [a, b, _, _] = address.octets();
            // The last ones are for networks between those of users and all others.
            let is_shared = a == 100 && b & 0xc0 == 64;
            address.is_loopback() || address.is_private() || address.is_link_local() || is_shared
        }
        IpAddr::V6(address) => {
            let [a, b, ..] = address.octets();
            address.is_loopback() || a & 0xfe == 0xfc || a == 0xfe && b & 0xc0 == 0x80
        }
    }
}

/// Whether no other node can be at an address: those for many at once, for examples, for
/// tests, and for other uses. Geth refuses nearly the same.
pub fn is_special(address: &IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(address) => matches!(
            address.octets(),
            [0, ..]
                | [192, 0, 0 | 2, _]
                | [192, 31, 196, _]
                | [192, 52, 193, _]
                | [192, 88, 99, _]
                | [192, 175, 48, _]
                | [198, 18 | 19, ..]
                | [198, 51, 100, _]
                | [203, 0, 113, _]
                | [224..=255, ..]
        ),
        IpAddr::V6(address) => match address.segments() {
            [0, 0, 0, 0, 0, 0, 0, 0] | [0xff00..=0xffff, ..] => true,
            [0x100, 0, 0, 0, ..] | [0x2002, ..] => true,
            [0x2001, second, ..] => {
                second <= 5 || (0x10..0x30).contains(&second) || second == 0xdb8
            }
            _ => false,
        },
    }
}

/// The network that an address is in: the first 24 bits, or 32 of a long one. Whoever wants
/// can have many of the networks with 64 bits.
pub fn net_of(address: &IpAddr) -> [u8; 8] {
    let mut out = [0; 8];
    match address.to_canonical() {
        IpAddr::V4(address) => out[5..].copy_from_slice(&address.octets()[..3]),
        IpAddr::V6(address) => out[..4].copy_from_slice(&address.octets()[..4]),
    }
    out
}

/// Whether two addresses probably are those of the same computer. One with a long address has
/// all with the same first 64 bits.
fn is_same_computer(a: &IpAddr, b: &IpAddr) -> bool {
    match (a.to_canonical(), b.to_canonical()) {
        (IpAddr::V6(a), IpAddr::V6(b)) => a.octets()[..8] == b.octets()[..8],
        (a, b) => a == b,
    }
}

pub fn pause(milliseconds: u64) {
    thread::sleep(Duration::from_millis(milliseconds));
}

fn broken(what: &str) -> std::io::Error {
    std::io::Error::other(String::from(what))
}

/// The key and the address in the name of a node, and where it can be asked for others.
/// Either port can be 0, if the node does only one of both.
pub fn read_name(name: &str) -> Option<(PublicKey, SocketAddr, u16)> {
    if let Some(record) = Record::read_name(name) {
        return Some((
            record.key,
            SocketAddr::new(record.ip?, record.tcp),
            record.udp,
        ));
    }
    let (key, address, port) = eth::read_enode(name)?;
    let address: SocketAddr = address.parse().ok()?;
    Some((key, address, port.unwrap_or(address.port())))
}

fn enode(key: &PublicKey, address: &SocketAddr) -> String {
    format!("enode://{}@{address}", &to_hex(key)[2..])
}

/// Writes a whole file, or leaves the old one.
fn put_in_place(path: &str, bytes: &[u8]) -> std::io::Result<()> {
    let new = format!("{path}.new");
    std::fs::write(&new, bytes)?;
    std::fs::rename(&new, path)
}

/// What users can see of the other nodes.
fn neighbors(peers: &[Arc<Peer>]) -> Vec<Neighbor> {
    let mut out = Vec::new();
    for peer in peers {
        out.push(Neighbor {
            enode: enode(&peer.key, &peer.address),
            name: peer.name.clone(),
            address: format!("{}", peer.address),
            own_address: format!("{}", peer.own_address),
            has_called: !peer.was_called,
            version: peer.agreed.eth,
        });
    }
    out
}

fn short(key: &PublicKey) -> String {
    to_hex(&key[..4])
}

impl Peer {
    /// Has a message sent after those that wait. Returns false if that can't be, such as for
    /// a node that takes nothing.
    fn send(&self, kind: u64, payload: &[u8]) -> bool {
        if payload.len() + 16 > MOST_MESSAGE || !self.is_here() {
            return false;
        }
        let number = match self.agreed.number_of(kind) {
            Some(number) => number,
            None => return false,
        };
        {
            let mut outbox = lock(&self.outbox);
            if outbox.size > MOST_WAITING {
                return false;
            }
            outbox.size += payload.len();
            let message = (number, payload.to_vec());
            if number == eth::DISCONNECT {
                outbox.messages.push_front(message);
            } else {
                outbox.messages.push_back(message);
            }
        }
        self.wake_writer();
        true
    }

    /// The same for an answer. Whoever asks for a lot has to take it too, so this waits.
    fn answer(&self, kind: u64, payload: &[u8]) {
        while self.is_here() && lock(&self.outbox).size >= MUCH_WAITING {
            pause(2);
        }
        self.send(kind, payload);
    }

    /// Sends the messages, until the connection ends.
    fn write(&self, mut line: Line) {
        *lock(&self.writer) = Some(thread::current());
        while self.is_here() {
            let next = lock(&self.outbox).messages.pop_front();
            let (number, payload) = match next {
                Some(next) => next,
                None => {
                    thread::park_timeout(Duration::from_secs(1));
                    continue;
                }
            };
            let frame = line.sender.seal(number, &payload);
            let is_sent = write_in_time(&mut line.stream, &frame, in_seconds(SEND_TIME)).is_ok();
            let mut outbox = lock(&self.outbox);
            outbox.size -= payload.len();
            drop(outbox);
            if !is_sent || number == eth::DISCONNECT {
                self.leave();
            }
        }
    }

    fn wake_writer(&self) {
        if let Some(writer) = &*lock(&self.writer) {
            writer.unpark();
        }
    }

    fn leave(&self) {
        if !self.is_gone.swap(true, Ordering::SeqCst) {
            let _ = self.stream.shutdown(Shutdown::Both);
            self.wake_writer();
        }
    }

    fn is_here(&self) -> bool {
        !self.is_gone.load(Ordering::SeqCst)
    }

    /// Counts a bad or missing answer.
    pub fn blame(&self) {
        if self.trouble.fetch_add(1, Ordering::SeqCst) + 1 >= MOST_TROUBLE {
            // The connection ends when this has been sent.
            if !self.send(eth::DISCONNECT, &eth::reason(USELESS)) {
                self.leave();
            }
        }
    }

    /// Forgets the bad answers after a good one.
    pub fn praise(&self) {
        self.trouble.store(0, Ordering::SeqCst);
    }

    /// Asks, and waits for the answer.
    pub fn ask(
        &self,
        network: &Network,
        kind: u64,
        payload: impl Fn(u64) -> Vec<u8>,
    ) -> Option<Vec<u8>> {
        self.ask_until(network, kind, payload, |_| false)
    }

    /// The same, but gives up earlier if this holds after so many milliseconds.
    fn ask_until(
        &self,
        network: &Network,
        kind: u64,
        payload: impl Fn(u64) -> Vec<u8>,
        is_enough: impl Fn(u64) -> bool,
    ) -> Option<Vec<u8>> {
        let id = network.next_request.fetch_add(1, Ordering::SeqCst) as u64;
        lock(&self.answers).insert(
            id,
            Pending {
                proof: kind == eth::GET_DEPENDENCY_PROOFS,
                answer: None,
            },
        );
        let mut found = None;
        if self.send(kind, &payload(id)) {
            let start = Instant::now();
            let mut looked = 0;
            while self.is_here() {
                let time = start.elapsed().as_millis() as u64;
                if time >= ANSWER_TIME
                    || lock(&self.answers)
                        .get(&id)
                        .is_some_and(|p| p.answer.is_some())
                {
                    break;
                }
                if time >= looked + 100 {
                    looked = time;
                    if is_enough(time) {
                        break;
                    }
                }
                pause(2);
            }
        }
        if let Some(pending) = lock(&self.answers).remove(&id) {
            found = pending.answer;
        }
        found
    }

    fn pace(&self, what: What) -> Pace {
        lock(&self.paces)[what as usize]
    }

    /// Whether it probably doesn't have the block with this number.
    fn is_lacking(&self, what: What, number: u64) -> bool {
        if let Some((first, since)) = self.pace(what).lacked {
            if number >= first && since.elapsed().as_secs() < REST {
                return true;
            }
        }
        // Headers are there for all blocks, and the caller may not know the number.
        let (oldest, newest) = *lock(&self.range);
        what == What::Bodies && (number < oldest || number > newest.saturating_add(UNTOLD))
    }

    /// Notes how long an answer with so many of the wanted items has taken. `ahead` is how
    /// many questions it had then, with this one.
    fn note(&self, what: What, number: u64, time: Duration, ahead: u64, got: u64, wanted: u64) {
        let time = time.as_micros() as u64;
        let mut paces = lock(&self.paces);
        let pace = &mut paces[what as usize];
        if got == 0 {
            pace.lacked = Some((number, Instant::now()));
            // It may be slow, or just have nothing.
            if time / 1000 >= SLOW {
                pace.cost = std::cmp::max(pace.cost, 2 * time / LEAST_SHOWN);
            }
            return;
        }
        pace.lacked = None;
        // Few items show something only if more were wanted.
        let count = if got < wanted {
            got
        } else {
            std::cmp::max(got, LEAST_SHOWN)
        };
        let cost = time / (ahead * count) + 1;
        pace.cost = if pace.cost == 0 {
            cost
        } else {
            (3 * pace.cost + cost) / 4
        };
    }

    fn remember(&self, hash: &Hash) -> bool {
        let mut has = lock(&self.has);
        if has.len() >= MOST_REMEMBERED {
            has.clear();
        }
        has.insert(*hash)
    }
}

/// How many transactions of a node have been looked at since the last pause, and how many of
/// them were refused.
#[derive(Default)]
struct Checked {
    all: usize,
    refused: usize,
}

impl Checked {
    fn is_junk(&self) -> bool {
        self.refused > self.all / 4
    }

    /// Lets some time pass before the next one if most others were junk.
    fn wait(&mut self) {
        if self.all >= CHECKED_AT_ONCE {
            if self.is_junk() {
                pause(REFUSED_PAUSE);
            }
            *self = Checked::default();
        }
    }
}

impl Contact {
    pub fn new(key: PublicKey, address: SocketAddr, is_fixed: bool, is_new: bool) -> Contact {
        Contact {
            key,
            address,
            is_fixed,
            is_new,
            next: Instant::now(),
            failures: 0,
            is_called: false,
        }
    }
}

impl Network {
    pub fn new(
        key: Key,
        port: u64,
        node: &Node,
        seed: [u8; 32],
        is_snap: bool,
        history: usize,
    ) -> Network {
        let first = node.first;
        let start = match node.block(&first) {
            Some(known) => known.header.timestamp,
            None => 0,
        };
        Network {
            key,
            port,
            config: node.config.clone(),
            first,
            forks: Forks::new(&node.config, &first, start),
            random: Mutex::new(Random::new(seed)),
            peers: Mutex::new(Vec::new()),
            contacts: Mutex::new(Vec::new()),
            next_request: AtomicUsize::new(1),
            picky: Mutex::new(BTreeSet::new()),
            serving: Mutex::new(()),
            announced: Mutex::new(Announced::default()),
            is_snap,
            history,
        }
    }

    pub fn public(&self) -> &PublicKey {
        &self.key.public
    }

    /// The name by which others can call this node at an address.
    pub fn enode(&self, address: &SocketAddr) -> String {
        enode(&self.key.public, address)
    }

    pub fn add_contact(&self, new: Contact) {
        // Some nodes only tell others where nodes are.
        if new.address.port() != 0 && new.key != self.key.public {
            add_contact(&mut lock(&self.contacts), new);
        }
    }

    /// Whether the user has named a node.
    fn is_fixed(&self, key: &PublicKey) -> bool {
        lock(&self.contacts)
            .iter()
            .any(|contact| contact.is_fixed && contact.key == *key)
    }

    /// Why another node can't be connected besides these, if so.
    fn refusal(
        &self,
        peers: &[Arc<Peer>],
        key: &PublicKey,
        address: &IpAddr,
        was_called: bool,
    ) -> Option<(u64, &'static str)> {
        if peers.iter().any(|peer| peer.key == *key) {
            return Some((ALREADY, "it is connected already"));
        }
        // This node calls no more than it wants.
        if was_called || self.is_fixed(key) {
            return None;
        }
        let (mut taken, mut beside) = (0, 0);
        for peer in peers {
            if !peer.was_called && !self.is_fixed(&peer.key) {
                taken += 1;
                if net_of(&peer.address.ip()) == net_of(address) {
                    beside += 1;
                }
            }
        }
        if taken >= MOST_TAKEN || (beside >= MOST_BESIDE && !is_near(address)) {
            return Some((TOO_MANY, "there are enough others"));
        }
        None
    }

    /// Adds the node with this record, at `ip`, if it has the same chain.
    pub fn add_record(&self, record: &Record, ip: &IpAddr) {
        if let Some(fork) = &record.fork {
            if self.has_fork(fork) && record.tcp != 0 && !is_special(ip) {
                let address = SocketAddr::new(*ip, record.tcp);
                let is_new = self.is_newest(fork);
                self.add_contact(Contact::new(record.key, address, false, is_new));
            }
        }
    }

    pub fn contact_count(&self) -> usize {
        lock(&self.contacts).len()
    }

    /// Whether this is the fork that the chain is in now, going by the clock.
    pub fn is_newest(&self, fork: &ForkId) -> bool {
        let now = match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(time) => time.as_secs(),
            Err(_) => 0,
        };
        self.forks.at(u64::MAX, now).sum == fork.sum
    }

    /// Whether the chain has such a fork.
    pub fn has_fork(&self, fork: &ForkId) -> bool {
        self.forks.has(fork)
    }

    fn peers(&self) -> Vec<Arc<Peer>> {
        lock(&self.peers).clone()
    }

    /// The fork of a block with this number and time.
    pub fn fork_at(&self, number: u64, time: u64) -> ForkId {
        self.forks.at(number, time)
    }

    fn status(&self, shared: &Shared, version: u64) -> Status {
        let node = shared.node();
        let head = node.head_header();
        Status {
            version,
            network: self.config.chain_id,
            first: self.first,
            fork: self.forks.at(head.number, head.timestamp),
            oldest: node.oldest(),
            newest: head.number,
            newest_hash: head.hash,
        }
    }

    // The start of a connection.

    fn call(&self, shared: &Shared, key: &PublicKey, address: &SocketAddr) -> std::io::Result<()> {
        let mut stream = TcpStream::connect_timeout(address, Duration::from_secs(5))?;
        let end = in_seconds(START_TIME);
        stream.set_nodelay(true)?;
        let opening = Opening::new(&self.key, key, &mut lock(&self.random))
            .ok_or(broken("it has no valid key"))?;
        write_in_time(&mut stream, &opening.message, end)?;
        let answer = read_handshake(&mut stream, end)?;
        let session = opening
            .finish(&self.key, &answer, &mut lock(&self.random))
            .ok_or(broken("its handshake is wrong"))?;
        self.talk(shared, stream, session, key, true, end)
    }

    fn take_call(&self, shared: &Shared, mut stream: TcpStream) -> std::io::Result<()> {
        let end = in_seconds(START_TIME);
        stream.set_nodelay(true)?;
        let message = read_handshake(&mut stream, end)?;
        let taken = p2p::accept(&self.key, &message, &mut lock(&self.random));
        let (key, answer, session) = taken.ok_or(broken("its handshake is wrong"))?;
        write_in_time(&mut stream, &answer, end)?;
        self.talk(shared, stream, session, &key, false, end)
    }

    /// Runs a connection until it ends. The other node has to send its status until `end`.
    fn talk(
        &self,
        shared: &Shared,
        mut stream: TcpStream,
        session: p2p::Session,
        key: &PublicKey,
        was_called: bool,
        end: Instant,
    ) -> std::io::Result<()> {
        let p2p::Session {
            sender,
            mut receiver,
        } = session;
        let mut line = Line {
            stream: stream.try_clone()?,
            sender,
        };
        // The nodes of tries, which only version 1 has, are needed for a state.
        let versions: &[u64] = if self.is_snap && shared.node().is_new() {
            &snap::VERSIONS_TO_SYNC
        } else {
            &snap::VERSIONS
        };
        let eth_versions: &[u64] = if self.config.has_combined_proofs() {
            &eth::PROOF_VERSIONS
        } else {
            &eth::VERSIONS
        };
        let hello = Hello::encode_for(
            &node::client_name(),
            versions,
            self.port,
            &self.key.public,
            eth_versions,
        );
        let frame = line.sender.seal(eth::HELLO, &hello);
        write_in_time(&mut line.stream, &frame, end)?;
        let (kind, payload) = read_message(&mut stream, &mut receiver, end)?;
        if kind == eth::DISCONNECT {
            return Err(refused(&payload));
        }
        if kind != eth::HELLO {
            return Err(broken("it doesn't say hello"));
        }
        let hello = Hello::decode(&payload).map_err(|_| broken("its hello is wrong"))?;
        if hello.key != *key {
            return Err(broken("it has another key"));
        }
        line.sender.is_compressed = true;
        receiver.is_compressed = true;
        let mut say_goodbye = |reason: u64, why: &str| {
            let frame = line.sender.seal(eth::DISCONNECT, &eth::reason(reason));
            let _ = write_in_time(&mut line.stream, &frame, end);
            Err(broken(why))
        };
        let agreed = match hello.agreed_for(versions, eth_versions) {
            Some(agreed) => agreed,
            None => return say_goodbye(USELESS, "no common eth version"),
        };
        let address = stream.peer_addr()?;
        if let Some((reason, why)) = self.refusal(&self.peers(), key, &address.ip(), was_called) {
            return say_goodbye(reason, why);
        }

        let own = self.status(shared, agreed.eth);
        let frame = line.sender.seal(eth::STATUS, &own.encode());
        write_in_time(&mut line.stream, &frame, end)?;
        let status = loop {
            let (kind, payload) = read_message(&mut stream, &mut receiver, end)?;
            match kind {
                eth::STATUS => {
                    break Status::decode(&payload).map_err(|_| broken("its status is wrong"))?;
                }
                eth::DISCONNECT => return Err(refused(&payload)),
                eth::PING => {
                    let frame = line.sender.seal(eth::PONG, &[0xc0]);
                    write_in_time(&mut line.stream, &frame, end)?;
                }
                _ => return Err(broken("it doesn't start with its status")),
            }
        };
        if status.version != agreed.eth
            || status.network != own.network
            || status.first != own.first
        {
            return Err(broken("it is in another network"));
        }
        if !self.forks.has(&status.fork) {
            return Err(broken("it has other forks"));
        }
        receiver.most = MOST_MESSAGE;

        let peer = Arc::new(Peer {
            handshake_fork: status.fork,
            key: *key,
            name: hello.name,
            agreed,
            stream: stream.try_clone()?,
            outbox: Mutex::new(Outbox::default()),
            writer: Mutex::new(None),
            range: Mutex::new((status.oldest, status.newest)),
            paces: Mutex::new([Pace::default(); 2]),
            answers: Mutex::new(BTreeMap::new()),
            trouble: AtomicUsize::new(0),
            is_gone: AtomicBool::new(false),
            needs_pool: AtomicBool::new(true),
            was_called,
            address,
            own_address: stream.local_addr()?,
            has: Mutex::new(BTreeSet::new()),
            given: Mutex::new(None),
        });
        {
            let mut peers = lock(&self.peers);
            // Others may have come since.
            if let Some((_, why)) = self.refusal(&peers, key, &address.ip(), was_called) {
                return Err(broken(why));
            }
            peers.push(Arc::clone(&peer));
            shared.node().peers = neighbors(&peers);
        }
        let writer = Arc::clone(&peer);
        thread::spawn(move || writer.write(line));
        let snap = match agreed.snap {
            Some(version) => format!(" and snap/{version}"),
            None => String::new(),
        };
        tell(&[format!(
            "peer {} {} with eth/{}{snap} is at block {}",
            short(key),
            peer.name,
            agreed.eth,
            status.newest
        )]);
        let result = self.listen_to(shared, &peer, &mut stream, &mut receiver);
        if let Err(error) = &result {
            // The connection ends when this has been sent.
            if error.kind() == AGAINST_RULES && peer.send(eth::DISCONNECT, &eth::reason(WRONG)) {
                let start = Instant::now();
                while peer.is_here() && start.elapsed().as_secs() < 1 {
                    pause(5);
                }
            }
        }
        peer.leave();
        let given = *lock(&peer.given);
        if given.is_some_and(|time| time.elapsed().as_secs() < 3) {
            let mut picky = lock(&self.picky);
            if picky.len() >= MOST_CONTACTS {
                picky.clear();
            }
            picky.insert(*key);
        }
        let mut peers = lock(&self.peers);
        peers.retain(|other| other.key != *key);
        shared.node().peers = neighbors(&peers);
        // Retire requests before another connection can reuse this public key.
        let retry = lock(&self.announced).disconnected(key);
        drop(peers);
        self.ask_next(shared, retry);
        if let Err(error) = result {
            tell(&[format!(
                "peer {} {} has left: {error}",
                short(key),
                peer.name
            )]);
            if error.kind() == FULL {
                return Err(error);
            }
        }
        Ok(())
    }

    // While a connection lasts.

    fn listen_to(
        &self,
        shared: &Shared,
        peer: &Arc<Peer>,
        stream: &mut TcpStream,
        receiver: &mut p2p::Receiver,
    ) -> std::io::Result<()> {
        let wrong = |_| against_rules("it has sent a wrong message");
        // While others keep this busy, a node gets nothing, as if the state weren't here. If it
        // had to wait, so would what it sends itself.
        let turn = || lock_within(&self.serving, MOST_TURN);
        let mut checked = Checked::default();
        let mut budget = ServeBudget::default();
        while peer.is_here() {
            let (number, payload) = read_message(stream, receiver, in_seconds(PATIENCE))?;
            let kind = peer
                .agreed
                .kind_of(number)
                .ok_or(against_rules("it has sent a message that it can't have"))?;
            match kind {
                eth::DISCONNECT => return Err(refused(&payload)),
                eth::PING => {
                    peer.answer(eth::PONG, &[0xc0]);
                }
                eth::HEADERS
                | eth::BODIES
                | eth::RECEIPTS
                | eth::DEPENDENCY_PROOFS
                | eth::ACCESS_LISTS
                | snap::ACCOUNTS
                | snap::SLOTS
                | snap::CODES
                | snap::NODES => {
                    let id = eth::answer_id(&payload).map_err(wrong)?;
                    if let Some(pending) = lock(&peer.answers).get_mut(&id) {
                        if pending.proof != (kind == eth::DEPENDENCY_PROOFS) {
                            return Err(against_rules("wrong response type for proof request"));
                        }
                        if pending.answer.is_none() {
                            pending.answer = Some(payload);
                        }
                    }
                }
                eth::RANGE => {
                    *lock(&peer.range) = eth::read_range(&payload).map_err(wrong)?;
                }
                eth::GET_HEADERS => {
                    let (id, request) = HeaderRequest::decode(&payload).map_err(wrong)?;
                    let items = headers_for(shared, &request);
                    peer.answer(eth::HEADERS, &eth::answer(id, &items));
                }
                eth::GET_BODIES => {
                    let (id, hashes) = eth::read_ask_for(&payload, MOST_ITEMS).map_err(wrong)?;
                    let items = bodies_for(shared, &hashes);
                    peer.answer(eth::BODIES, &eth::answer(id, &items));
                }
                eth::GET_DEPENDENCY_PROOFS => {
                    let (id, hashes) = eth::proof_request(&payload, MOST_ITEMS).map_err(wrong)?;
                    let mut items = Vec::new();
                    let available = budget.available();
                    for hash in hashes.iter().take(BODIES_AT_ONCE) {
                        if items.len() >= MOST_ANSWER || items.len() >= available {
                            break;
                        }
                        let proof = match shared.node_after_others().combined_proof(hash) {
                            Ok(proof) => proof.unwrap_or_default(),
                            Err(problem) => {
                                tell(&[problem]);
                                break;
                            }
                        };
                        eth::put_dependency_proof(&mut items, &proof);
                    }
                    if items.len() > hashes.len() {
                        tell(&[format!(
                            "eth/74 serving {} encoded proof bytes",
                            items.len()
                        )]);
                    }
                    budget.charge(items.len());
                    peer.answer(eth::DEPENDENCY_PROOFS, &eth::answer(id, &items));
                }
                eth::GET_CELLS => {
                    peer.answer(eth::CELLS, &eth::no_cells(&payload).map_err(wrong)?);
                }
                eth::GET_RECEIPTS => {
                    let version = peer.agreed.eth;
                    let asked = eth::read_ask_for_receipts(&payload, version, MOST_ITEMS);
                    let (id, first, hashes) = asked.map_err(wrong)?;
                    let (is_partial, items) = receipts_for(shared, &hashes, first, version >= 70);
                    let answer = eth::answer_receipts(id, version, is_partial, &items);
                    peer.answer(eth::RECEIPTS, &answer);
                }
                eth::GET_ACCESS_LISTS => {
                    let (id, hashes) = eth::read_ask_for(&payload, MOST_ITEMS).map_err(wrong)?;
                    let items = access_lists_for(shared, &hashes, MOST_ANSWER);
                    peer.answer(eth::ACCESS_LISTS, &eth::answer(id, &items));
                }
                snap::GET_ACCOUNTS => {
                    let (id, request) = AccountRequest::decode(&payload).map_err(wrong)?;
                    let found = turn().and_then(|_turn| serve::accounts(shared, &request));
                    let (accounts, proof) = found.unwrap_or_default();
                    let answer = snap::answer_accounts(id, &accounts, &proof);
                    peer.answer(snap::ACCOUNTS, &answer);
                }
                snap::GET_SLOTS => {
                    let (id, request) = SlotRequest::decode(&payload, MOST_ITEMS).map_err(wrong)?;
                    let found = turn().and_then(|_turn| serve::slots(shared, &request));
                    let (slots, proof) = found.unwrap_or_default();
                    peer.answer(snap::SLOTS, &snap::answer_slots(id, &slots, &proof));
                }
                snap::GET_CODES => {
                    let (id, hashes, most) =
                        snap::read_by_hash(&payload, MOST_ITEMS).map_err(wrong)?;
                    let found = turn().map(|_turn| serve::codes(shared, &hashes, most));
                    let codes = found.unwrap_or_default();
                    peer.answer(snap::CODES, &snap::answer_strings(id, &codes));
                }
                snap::GET_NODES => {
                    let (id, request) = NodeRequest::decode(&payload, MOST_ITEMS).map_err(wrong)?;
                    let found = turn().map(|_turn| serve::nodes(shared, &request));
                    let nodes = found.unwrap_or_default();
                    peer.answer(snap::NODES, &snap::answer_strings(id, &nodes));
                }
                snap::GET_LISTS => {
                    let (id, hashes, most) =
                        snap::read_by_hash(&payload, MOST_ITEMS).map_err(wrong)?;
                    let most = std::cmp::min(most, MOST_ANSWER as u64) as usize;
                    let items = access_lists_for(shared, &hashes, most);
                    peer.answer(snap::LISTS, &eth::answer(id, &items));
                }
                eth::NEW_TRANSACTIONS => {
                    let announced =
                        eth::read_announcement_for(&payload, peer.agreed.eth).map_err(wrong)?;
                    self.want(shared, peer, &announced);
                }
                eth::GET_TRANSACTIONS => {
                    let (id, hashes) = eth::read_ask_for(&payload, MOST_ITEMS).map_err(wrong)?;
                    let items = transactions_for(shared, peer, &hashes);
                    peer.answer(eth::POOLED_TRANSACTIONS, &eth::answer(id, &items));
                }
                eth::TRANSACTIONS | eth::POOLED_TRANSACTIONS => {
                    let is_answer = kind == eth::POOLED_TRANSACTIONS;
                    let sent = eth::transactions(&payload, is_answer).map_err(wrong)?;
                    self.take_transactions(shared, peer, sent, is_answer, &mut checked)
                        .map_err(against_rules)?;
                    if is_answer {
                        let id = eth::answer_id(&payload).map_err(wrong)?;
                        let missing = lock(&self.announced).answered(id, &peer.key);
                        self.ask_next(shared, missing);
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Asks for announced transactions that this node doesn't have, unless another node is
    /// being asked for them.
    fn want(&self, shared: &Shared, peer: &Peer, announced: &[(u8, usize, Hash)]) {
        for (_, _, hash) in announced {
            peer.remember(hash);
        }
        let mut missing = Vec::new();
        {
            let node = shared.node();
            if node.is_behind {
                return;
            }
            for (kind, size, hash) in announced {
                if !(peer.agreed.eth >= 72 && *kind == 3) && !node.has_payload(hash) {
                    missing.push((*kind, *size, *hash));
                }
            }
        }
        let mut now = Vec::new();
        let mut known = lock(&self.announced);
        missing.truncate(known.room(&peer.key));
        for (kind, size, hash) in missing {
            let source = Source {
                node: peer.key,
                kind,
                size,
            };
            if known.announce(&hash, source) {
                now.push((size, hash));
            }
        }
        self.ask_for_transactions(&mut known, peer, &now);
    }

    fn ask_for_transactions(&self, known: &mut Announced, peer: &Peer, all: &[(usize, Hash)]) {
        // Blobs are large, and other nodes leave out what doesn't fit in an answer.
        let (mut part, mut part_size) = (Vec::new(), 0usize);
        for (count, (size, hash)) in all.iter().enumerate() {
            part.push(*hash);
            part_size = part_size.saturating_add(*size);
            let is_last = count + 1 == all.len();
            if is_last || part.len() == 256 || part_size >= MOST_ANSWER / 2 {
                let id = self.next_request.fetch_add(1, Ordering::SeqCst) as u64;
                known.ask(id, &peer.key, &part);
                peer.send(eth::GET_TRANSACTIONS, &eth::ask_for(id, &part));
                part.clear();
                part_size = 0;
            }
        }
    }

    /// Asks these nodes for transactions that others haven't given.
    fn ask_next(&self, shared: &Shared, next: Vec<(Hash, Source)>) {
        if next.is_empty() {
            return;
        }
        let is_behind = shared.node().is_behind;
        let peers = self.peers();
        let mut known = lock(&self.announced);
        if is_behind {
            known.clear();
            return;
        }
        let mut by_node: BTreeMap<PublicKey, Vec<(usize, Hash)>> = BTreeMap::new();
        for (hash, source) in next {
            by_node
                .entry(source.node)
                .or_default()
                .push((source.size, hash));
        }
        for (key, all) in by_node {
            match peers.iter().find(|peer| peer.key == key) {
                Some(peer) => self.ask_for_transactions(&mut known, peer, &all),
                // The next round finds out who else has them.
                None => {
                    let id = self.next_request.fetch_add(1, Ordering::SeqCst) as u64;
                    let hashes: Vec<Hash> = all.iter().map(|(_, hash)| *hash).collect();
                    known.ask(id, &key, &hashes);
                }
            }
        }
    }

    /// Takes transactions into the pool. Says what is wrong if the node that has sent them
    /// breaks the rules. Geth ends the connection for the same reasons.
    fn take_transactions(
        &self,
        shared: &Shared,
        peer: &Peer,
        transactions: Vec<Vec<u8>>,
        is_answer: bool,
        checked: &mut Checked,
    ) -> Result<(), &'static str> {
        let mut names = BTreeSet::new();
        for raw in transactions {
            // Without blobs, this is also what others call it.
            let name = keccak256(&raw);
            if !names.insert(name) {
                continue;
            }
            let (fork, same_fork) = {
                let node = shared.node_after_others();
                if node.is_behind {
                    return Ok(());
                }
                if node.has_payload(&name) {
                    peer.remember(&name);
                    lock(&self.announced).done(&name, false);
                    continue;
                }
                let head = node.head_header();
                (
                    node.fork(),
                    self.fork_at(head.number, head.timestamp) == peer.handshake_fork,
                )
            };
            // Finding out who has signed it takes most of the time, and needs no node.
            checked.wait();
            checked.all += 1;
            let mut offer = match Offer::from_peer(&raw, fork) {
                Ok(offer) => offer,
                Err(reason) => {
                    checked.refused += 1;
                    lock(&self.announced).done(&name, false);
                    if same_fork && matches!(reason, node::Rejection::InvalidFrame(_)) {
                        return Err("invalid frame transaction under shared fork rules");
                    }
                    continue;
                }
            };
            let name = *offer.name();
            if is_answer {
                let said = lock(&self.announced).said(&name, &peer.key);
                if let Some(said) = said {
                    let kind = if raw[0] < 0xc0 { raw[0] } else { 0 };
                    if said.kind != kind || said.size.abs_diff(raw.len()) > MOST_WRONG_SIZE {
                        return Err("its transaction isn't what it has announced");
                    }
                }
            }
            if offer.lacks_blobs() {
                return Err("its transaction has no blobs, or others");
            }
            let offered = shared.node_after_others().take_offer(&offer, false);
            // Many aren't valid here any more, or not yet.
            let taken = match offered {
                Ok(None) => {
                    if !has_right_proofs(&raw) {
                        return Err("it has sent blobs with wrong proofs");
                    }
                    offer.find_signers();
                    shared.node_after_others().take_offer(&offer, true)
                }
                offered => offered,
            };
            checked.refused += !matches!(taken, Ok(Some(_))) as usize;
            let is_bad = match taken {
                Ok(Some(_)) => {
                    peer.remember(&name);
                    false
                }
                Ok(None) => true,
                Err(reason) => !node::may_pass(&reason),
            };
            lock(&self.announced).done(&name, is_bad);
        }
        Ok(())
    }

    // Other nodes to call.

    /// Calls other nodes, keeps the connections alive, and tells the others of new
    /// transactions and blocks.
    pub fn manage(self: Arc<Network>, shared: Arc<Shared>, path: &str) {
        let mut last_ping = Instant::now();
        let mut last_note = Instant::now();
        let mut noted = String::new();
        let mut last_head = 0;
        shared.node().teller = Some(thread::current());
        loop {
            self.call_more(&shared);
            let peers = self.peers();
            if last_ping.elapsed().as_secs() >= PING_SECONDS {
                last_ping = Instant::now();
                for peer in &peers {
                    peer.send(eth::PING, &[0xc0]);
                }
            }
            if last_note.elapsed().as_secs() >= NOTE_SECONDS {
                last_note = Instant::now();
                let names = self.good_names();
                // If this doesn't work, only the next start takes longer.
                if names != noted && put_in_place(path, names.as_bytes()).is_ok() {
                    noted = names;
                }
            }
            let (fresh, inventory, oldest, head, hash, to_call) = {
                let mut node = shared.node();
                let fresh = node.take_fresh();
                // Share one metadata-only snapshot across concurrent handshakes.
                // Snapshot and fresh drain are atomic with respect to admission.
                let inventory = (!node.is_behind
                    && peers.iter().any(|p| p.needs_pool.load(Ordering::Relaxed)))
                .then(|| node.pool_announcements());
                let to_call = node.to_call.replace(Vec::new());
                let head = node.head_header();
                (
                    fresh,
                    inventory,
                    node.oldest(),
                    head.number,
                    head.hash,
                    to_call,
                )
            };
            for name in &to_call.unwrap_or_default() {
                if let Some((key, address, _)) = read_name(name) {
                    self.add_contact(Contact::new(key, address, true, true));
                }
            }
            let is_here = |key: &PublicKey| peers.iter().any(|peer| peer.key == *key);
            let late = lock(&self.announced).late(is_here);
            self.ask_next(&shared, late);
            for peer in &peers {
                let mut new = Vec::new();
                let is_picky = lock(&self.picky).contains(&peer.key);
                let replay = inventory
                    .as_ref()
                    .filter(|_| peer.needs_pool.swap(false, Ordering::Relaxed));
                // A snapshot includes all still-public fresh transactions.
                for transaction in replay.unwrap_or(&fresh) {
                    if (peer.agreed.eth >= 72 && transaction.0 == 3)
                        || (is_picky && has_frames_and_blobs(transaction.0, transaction.1))
                    {
                        continue;
                    }
                    if peer.remember(&transaction.2) {
                        new.push(*transaction);
                    }
                }
                for part in new.chunks(MOST_ITEMS) {
                    if !peer.send(
                        eth::NEW_TRANSACTIONS,
                        &eth::announce_for(part, peer.agreed.eth),
                    ) {
                        let mut known = lock(&peer.has);
                        for (_, _, hash) in part {
                            known.remove(hash);
                        }
                        peer.needs_pool.store(true, Ordering::Relaxed);
                    }
                }
            }
            // Once in an epoch, as the version 69 has it.
            if head >= last_head + 32 {
                last_head = head;
                for peer in &peers {
                    peer.send(eth::RANGE, &eth::range(oldest, head, &hash));
                }
            }
            // A transaction goes on at once, and those that come soon after it together.
            if !fresh.is_empty() {
                pause(TOGETHER);
            }
            thread::park_timeout(Duration::from_millis(200));
        }
    }

    /// The names of nodes to call after the next start, one in each line. Those with a
    /// connection come first.
    fn good_names(&self) -> String {
        let mut names = Vec::new();
        for peer in self.peers() {
            if peer.was_called {
                names.push(enode(&peer.key, &peer.address));
            }
        }
        for contact in lock(&self.contacts).iter() {
            let name = enode(&contact.key, &contact.address);
            if contact.is_new && contact.failures < 3 && !names.contains(&name) {
                names.push(name);
            }
        }
        names.truncate(MOST_NAMES);
        let mut out = names.join("\n");
        out.push('\n');
        out
    }

    fn call_more(self: &Arc<Network>, shared: &Arc<Shared>) {
        let peers = self.peers();
        let mut count = peers.iter().filter(|peer| peer.was_called).count();
        let mut contacts = lock(&self.contacts);
        count += contacts
            .iter()
            .filter(|contact| contact.is_called && !peers.iter().any(|p| p.key == contact.key))
            .count();
        let mut old = contacts
            .iter()
            .filter(|contact| !contact.is_new)
            .filter(|contact| contact.is_called || peers.iter().any(|peer| peer.key == contact.key))
            .count();
        for contact in contacts.iter_mut() {
            if contact.is_called || contact.next > Instant::now() {
                continue;
            }
            if count >= MOST_CALLED && !contact.is_fixed {
                continue;
            }
            if !contact.is_new && old >= MOST_OLD {
                continue;
            }
            if peers.iter().any(|peer| peer.key == contact.key) {
                continue;
            }
            contact.is_called = true;
            count += 1;
            old += !contact.is_new as usize;
            let (key, address, is_fixed) = (contact.key, contact.address, contact.is_fixed);
            let network = Arc::clone(self);
            let shared = Arc::clone(shared);
            thread::spawn(move || {
                let start = Instant::now();
                let result = network.call(&shared, &key, &address);
                if let (Err(error), true) = (&result, is_fixed) {
                    tell(&[format!(
                        "no connection to {} at {address}: {error}",
                        short(&key)
                    )]);
                }
                // Some say so, and others just hang up.
                let is_full = match &result {
                    Err(error) => [FULL, ErrorKind::UnexpectedEof].contains(&error.kind()),
                    Ok(()) => false,
                };
                let mut contacts = lock(&network.contacts);
                for contact in contacts.iter_mut() {
                    if contact.key == key {
                        contact.is_called = false;
                        if is_full {
                            contact.next = Instant::now() + Duration::from_secs(FULL_WAIT);
                            continue;
                        }
                        if result.is_ok() && start.elapsed().as_secs() > 60 {
                            contact.failures = 0;
                        } else if contact.failures < 6 {
                            contact.failures += 1;
                        }
                        let wait = 10u64 << contact.failures;
                        contact.next = Instant::now() + Duration::from_secs(wait);
                    }
                }
                // It can be found again later.
                contacts.retain(|contact| contact.is_fixed || contact.failures < 6);
            });
        }
    }

    /// Takes calls from other nodes for ever.
    pub fn listen(self: Arc<Network>, shared: Arc<Shared>, listener: TcpListener) {
        let open = Arc::new(AtomicUsize::new(0));
        // Each call costs some work, so nobody can call all the time.
        let mut recent: Vec<(IpAddr, Instant)> = Vec::new();
        loop {
            let (stream, address) = match listener.accept() {
                Ok((stream, address)) => (stream, address.ip()),
                Err(_) => {
                    pause(50);
                    continue;
                }
            };
            recent.retain(|(_, time)| time.elapsed().as_secs() < CALL_AGAIN);
            if !is_near(&address) {
                if !may_call(&recent, &address) {
                    continue;
                }
                recent.push((address, Instant::now()));
            }
            if open.fetch_add(1, Ordering::SeqCst) >= MOST_OPEN {
                open.fetch_sub(1, Ordering::SeqCst);
                continue;
            }
            let network = Arc::clone(&self);
            let shared = Arc::clone(&shared);
            let open = Arc::clone(&open);
            thread::spawn(move || {
                // Anyone can call, so what goes wrong there isn't worth a line.
                let _ = network.take_call(&shared, stream);
                open.fetch_sub(1, Ordering::SeqCst);
            });
        }
    }

    // Getting blocks.

    /// Gets the blocks that the consensus client wants, for ever.
    pub fn catch_up(self: Arc<Network>, shared: Arc<Shared>) {
        // Headers that have come before something went wrong.
        let mut kept = Vec::new();
        loop {
            pause(200);
            let wanted = shared.node().wanted();
            let target = match wanted {
                Some(target) => target,
                None => continue,
            };
            if self.peers().is_empty() {
                pause(1000);
                continue;
            }
            let mut start = Instant::now();
            let is_new = self.is_snap && shared.node().is_new();
            if is_new {
                // Blocks from a try that has failed.
                if let Err(problem) = shared.node().drop_unrun() {
                    tell(&[problem]);
                }
            }
            let most = if is_new {
                self.history.saturating_add(1 + sync::DISTANCE)
            } else {
                usize::MAX
            };
            let mut headers = match self.headers_before(&shared, &target, &[], most, &mut kept) {
                Some(headers) => headers,
                None => {
                    pause(2000);
                    continue;
                }
            };
            if is_new && headers.len() > sync::DISTANCE {
                headers = match self.skip_blocks(&shared, headers) {
                    Some(rest) => rest,
                    None => {
                        pause(2000);
                        continue;
                    }
                };
                start = Instant::now();
            }
            let count = headers.len();
            if count > 1 {
                tell(&[format!(
                    "gets {count} blocks up to {} from other nodes",
                    headers[count - 1].header.number
                )]);
            }
            let done = self.take_blocks(&shared, headers, true);
            if count > 1 || done < count {
                tell(&[format!(
                    "has got {done} of {count} blocks in {} s",
                    start.elapsed().as_secs()
                )]);
            }
            if done < count {
                pause(2000);
            }
        }
    }

    /// Gets the state after a block close to the last of these, and those before it without
    /// running them. Returns the headers that are left.
    fn skip_blocks(
        self: &Arc<Network>,
        shared: &Arc<Shared>,
        mut headers: Vec<Wanted>,
    ) -> Option<Vec<Wanted>> {
        let place = sync::get_state(self, shared, &mut headers)?;
        let rest = headers.split_off(place + 1);
        let (count, hash) = (headers.len(), headers[place].header.hash);
        let start = Instant::now();
        let done = self.take_blocks(shared, headers, false);
        tell(&[format!(
            "has got {done} of {count} blocks before that state in {} s",
            start.elapsed().as_secs()
        )]);
        if done < count {
            return None;
        }
        let path = shared.node_after_others().end_parts();
        let started = path
            .and_then(|path| sync::sync_file(&path))
            .and_then(|()| shared.node().start_from(&hash));
        if let Err(problem) = started {
            tell(&[problem]);
            return None;
        }
        Some(rest)
    }

    /// Those of the others that can give parts of states and for which this holds.
    pub fn peers_for_states(&self, is_able: impl Fn(&PublicKey) -> bool) -> Vec<Arc<Peer>> {
        let mut able = self.peers();
        able.retain(|peer| peer.is_here() && peer.agreed.snap == Some(1) && is_able(&peer.key));
        able
    }

    /// The node that would probably give headers or blocks up to this number first. If nobody
    /// should be asked now, this waits a little.
    fn choose(&self, what: What, number: u64) -> Option<Arc<Peer>> {
        let mut able = Vec::new();
        let (mut has_good, mut is_trying) = (false, false);
        for peer in self.peers() {
            if peer.is_here() {
                let Pace { asked, cost, .. } = peer.pace(what);
                let is_lacking = peer.is_lacking(what, number);
                has_good |= cost > 0 && !is_lacking;
                is_trying |= cost == 0 && asked > 0;
                able.push((peer, is_lacking, asked, cost));
            }
        }
        let mut best: Option<((bool, u64), Arc<Peer>)> = None;
        let mut is_busy = false;
        for (peer, is_lacking, asked, cost) in able {
            // A new one has to show first how fast it is. While there is a good one, this
            // goes for one after another, so that they can't hold everything up.
            if cost == 0 && (asked > 0 || has_good && is_trying) {
                is_busy |= !is_lacking;
                continue;
            }
            let rank = (is_lacking, (asked + 1).saturating_mul(cost));
            if best.as_ref().is_none_or(|(least, _)| rank < *least) {
                best = Some((rank, peer));
            }
        }
        match best {
            // Those that probably don't have it are only for when there is nobody else.
            Some(((is_lacking, _), peer)) if !(is_lacking && is_busy) => {
                lock(&peer.paces)[what as usize].asked += 1;
                Some(peer)
            }
            _ => {
                pause(10);
                None
            }
        }
    }

    /// Whether another node would give so many items sooner than this one, which hasn't
    /// answered for so many milliseconds.
    fn has_better(&self, than: &Peer, what: What, number: u64, count: u64, time: u64) -> bool {
        if time < SLOW {
            return false;
        }
        for peer in self.peers() {
            if peer.key == than.key || !peer.is_here() || peer.is_lacking(what, number) {
                continue;
            }
            let Pace { asked, cost, .. } = peer.pace(what);
            let least = if cost > 0 {
                let expected = (asked + 1).saturating_mul(cost).saturating_mul(count) / 1000;
                expected.saturating_mul(4)
            } else if asked == 0 {
                SLOW_IF_NEW
            } else {
                continue;
            };
            if time >= least {
                return true;
            }
        }
        false
    }

    /// Asks the node that `choose` has given for so many items. Then comes `Peer::note`,
    /// with the time and the number of its questions, which this returns too.
    fn ask_for(
        &self,
        peer: &Peer,
        what: What,
        number: u64,
        count: u64,
        payload: impl Fn(u64) -> Vec<u8>,
    ) -> (Option<Vec<Vec<u8>>>, Duration, u64) {
        let kind = match what {
            What::Headers => eth::GET_HEADERS,
            What::Bodies => eth::GET_BODIES,
        };
        let ahead = std::cmp::max(peer.pace(what).asked, 1);
        let start = Instant::now();
        let answer = peer.ask_until(self, kind, payload, |time| {
            self.has_better(peer, what, number, count, time)
        });
        let time = start.elapsed();
        lock(&peer.paces)[what as usize].asked -= 1;
        let is_silent = answer.is_none();
        let items = answer.and_then(|answer| eth::read_answer(&answer).ok());
        if items.is_none() && (!is_silent || time.as_millis() as u64 >= ANSWER_TIME) {
            peer.blame();
        }
        (items, time, ahead)
    }

    /// The headers from the first unknown block up to the target, from the oldest on, or the
    /// last ones if there are more than `most`. `known` are headers that are here already,
    /// from the oldest on. If others don't give all, `kept` has those that have come, from the
    /// newest on, and the next call can use them.
    pub fn headers_before(
        &self,
        shared: &Shared,
        target: &Hash,
        known: &[Wanted],
        most: usize,
        kept: &mut Vec<Wanted>,
    ) -> Option<Vec<Wanted>> {
        let mut out: Vec<Wanted> = Vec::new();
        let mut next = *target;
        let mut failures = 0;
        let mut told = Instant::now();
        loop {
            if kept.first().is_some_and(|one| one.header.hash == next) {
                let number = kept[0].header.number;
                if !fits_before(&out, number, &next) {
                    kept.clear();
                    return None;
                }
                out.append(kept);
                let last = &out[out.len() - 1].header;
                next = last.parent_hash;
                // Its parent may have come since.
                let before = number_of(shared, known, &next, last.number);
                if before.is_some() || out.len() >= most {
                    out.truncate(most);
                    out.reverse();
                    return Some(out);
                }
            }
            let peer = match self.choose(What::Headers, number_after(&out)) {
                Some(peer) => peer,
                None if self.peers().is_empty() => {
                    keep(kept, out);
                    return None;
                }
                None => continue,
            };
            let request = HeaderRequest {
                start: Start::Hash(next),
                count: HEADERS_AT_ONCE,
                skip: 0,
                is_back: true,
            };
            let number = number_after(&out);
            let (items, time, ahead) =
                self.ask_for(&peer, What::Headers, number, HEADERS_AT_ONCE, |id| {
                    request.encode(id)
                });
            let items = items.unwrap_or_default();
            if items.first().is_some_and(|raw| keccak256(raw) != next) {
                peer.blame();
            }
            let before = out.len();
            for raw in items {
                if keccak256(&raw) != next {
                    break;
                }
                let header = match Header::decode(&raw, &self.config) {
                    Ok((header, _)) => header,
                    Err(error) => {
                        tell(&[format!("the header {} is wrong: {error:?}", to_hex(&next))]);
                        return None;
                    }
                };
                let parent = header.parent_hash;
                let number = header.number;
                if !fits_before(&out, number, &next) {
                    return None;
                }
                out.push(Wanted { header, raw });
                next = parent;
                if out.len() == 1 {
                    let mut node = shared.node();
                    if number > node.highest {
                        node.highest = number;
                    }
                }
                if let Some(before) = number_of(shared, known, &parent, number) {
                    if number.checked_sub(1) != Some(before) {
                        tell(&[String::from("a block has a wrong number")]);
                        return None;
                    }
                    out.reverse();
                    return Some(out);
                }
                if number == 0 {
                    tell(&[String::from("the wanted block is in another chain")]);
                    return None;
                }
                if out.len() >= most {
                    out.reverse();
                    return Some(out);
                }
            }
            let got = (out.len() - before) as u64;
            peer.note(What::Headers, number, time, ahead, got, HEADERS_AT_ONCE);
            if got == 0 {
                // A node that doesn't have the block may be behind itself.
                failures += 1;
                if failures > 10 {
                    keep(kept, out);
                    return None;
                }
                pause(200);
            } else {
                peer.praise();
                failures = 0;
                if told.elapsed().as_secs() >= 8 {
                    told = Instant::now();
                    let number = out[out.len() - 1].header.number;
                    tell(&[format!("has the headers from block {number} on")]);
                }
            }
        }
    }

    /// Gets the blocks with these headers, and runs them or only stores them. Returns how
    /// many were valid.
    fn take_blocks(
        self: &Arc<Network>,
        shared: &Arc<Shared>,
        headers: Vec<Wanted>,
        is_run: bool,
    ) -> usize {
        let count = headers.len();
        // Limit the extra proof memory in the ready queue to 8 MiB per group.
        let needs_proofs = is_run && self.config.has_combined_proofs();
        let group_size = if needs_proofs { 8 } else { BODIES_AT_ONCE };
        let groups = count.div_ceil(group_size);
        let work = Arc::new(Work {
            group_size,
            needs_proofs,
            headers,
            next: AtomicUsize::new(0),
            done: AtomicUsize::new(0),
            is_over: AtomicBool::new(false),
            ready: Mutex::new(BTreeMap::new()),
            last: Mutex::new(Instant::now()),
        });
        let mut fetchers = 0;
        while fetchers < FETCHERS && fetchers < groups {
            let network = Arc::clone(self);
            let work = Arc::clone(&work);
            thread::spawn(move || network.fetch(&work));
            fetchers += 1;
        }
        let mut valid = 0;
        let mut told = Instant::now();
        let mut group = 0;
        while group < groups {
            let start = Instant::now();
            let payloads = loop {
                if let Some(payloads) = lock(&work.ready).remove(&group) {
                    break payloads;
                }
                // Blocks may come slowly, as long as some do.
                let idle = std::cmp::min(start.elapsed(), lock(&work.last).elapsed());
                if idle.as_secs() > MOST_IDLE {
                    work.is_over.store(true, Ordering::SeqCst);
                    return valid;
                }
                pause(2);
            };
            for payload in payloads {
                let (number, hash) = (payload.number, payload.hash);
                let status = if !is_run {
                    let header = &work.headers[valid].header;
                    match shared.node().add_unrun(header, &payload) {
                        Ok(()) => BlockStatus::Valid,
                        Err(problem) => BlockStatus::Failed(problem),
                    }
                } else {
                    let mut node = shared.node_after_others();
                    let status = node.insert(payload);
                    node.follow(&hash);
                    status
                };
                if let BlockStatus::Invalid { .. } = status {
                    let mut later = Vec::new();
                    for one in &work.headers[valid + 1..] {
                        later.push(one.header.hash);
                    }
                    shared.node_after_others().refuse_after(&hash, &later);
                }
                let problem = match status {
                    BlockStatus::Valid => None,
                    BlockStatus::Waiting => Some(String::from("has no known parent")),
                    BlockStatus::Invalid { reason, .. } => Some(format!("is invalid: {reason}")),
                    BlockStatus::Failed(problem) => Some(problem),
                };
                if let Some(problem) = problem {
                    tell(&[format!("block {number} {} {problem}", to_hex(&hash))]);
                    work.is_over.store(true, Ordering::SeqCst);
                    return valid;
                }
                valid += 1;
                if told.elapsed().as_secs() >= 8 {
                    told = Instant::now();
                    let what = if is_run { "is valid" } else { "is here" };
                    tell(&[format!("block {number} {} {what}", to_hex(&hash[..4]))]);
                }
            }
            group += 1;
            work.done.store(group, Ordering::SeqCst);
        }
        valid
    }

    /// Gets groups of blocks until there are no more.
    fn fetch(&self, work: &Work) {
        loop {
            let group = work.next.fetch_add(1, Ordering::SeqCst);
            let first = group * work.group_size;
            if first >= work.headers.len() {
                return;
            }
            while group >= work.done.load(Ordering::SeqCst) + MOST_GROUPS {
                if work.is_over.load(Ordering::SeqCst) {
                    return;
                }
                pause(5);
            }
            let end = std::cmp::min(first + work.group_size, work.headers.len());
            let wanted = &work.headers[first..end];
            let mut payloads = Vec::with_capacity(wanted.len());
            while payloads.len() < wanted.len() {
                if work.is_over.load(Ordering::SeqCst) {
                    return;
                }
                let number = wanted[wanted.len() - 1].header.number;
                let peer = match self.choose(What::Bodies, number) {
                    Some(peer) => peer,
                    None => continue,
                };
                if self.add_bodies(&peer, wanted, &mut payloads) {
                    *lock(&work.last) = Instant::now();
                } else {
                    pause(200);
                }
            }
            // Historical bodies below a trusted snap pivot are never re-executed.
            if work.needs_proofs && !self.fetch_proofs(work, wanted, &mut payloads) {
                return;
            }
            lock(&work.ready).insert(group, payloads);
        }
    }

    /// A body may have come from an older peer. Fetch the corresponding proofs
    /// independently, retaining verified entries across partial and sparse answers.
    fn fetch_proofs(&self, work: &Work, wanted: &[Wanted], payloads: &mut [Payload]) -> bool {
        let mut missing = Vec::new();
        for (i, block) in wanted.iter().enumerate() {
            if !self
                .config
                .rules_at(block.header.timestamp)
                .is_some_and(|rules| rules.fork >= chain::Rules::BOGOTA8288.fork)
            {
                continue;
            }
            let hash = block.header.combined_proof_hash;
            if hash == chain::NO_BYTES {
                payloads[i].combined_proof = Some(Vec::new());
            } else {
                missing.push(i);
            }
        }
        while !missing.is_empty() {
            let before = missing.len();
            for peer in self.peers() {
                if work.is_over.load(Ordering::SeqCst) {
                    return false;
                }
                if peer.agreed.eth < 74 || !peer.is_here() {
                    continue;
                }
                let hashes: Vec<_> = missing.iter().map(|&i| wanted[i].header.hash).collect();
                let expected: Vec<_> = missing
                    .iter()
                    .map(|&i| wanted[i].header.combined_proof_hash)
                    .collect();
                let Some(answer) = peer.ask_until(
                    self,
                    eth::GET_DEPENDENCY_PROOFS,
                    |id| eth::ask_for(id, &hashes),
                    |ms| work.is_over.load(Ordering::SeqCst) || ms >= 3000,
                ) else {
                    continue;
                };
                let Ok(items) = eth::dependency_proofs(&answer, &expected, chain::MOST_PROOF_SIZE)
                else {
                    peer.leave();
                    continue;
                };
                for (&i, item) in missing.iter().zip(items) {
                    if let Some(proof) = item {
                        payloads[i].combined_proof = Some(proof.to_vec());
                        tell(&[format!(
                            "eth/74 received {} proof bytes for block {}",
                            proof.len(),
                            payloads[i].number
                        )]);
                        *lock(&work.last) = Instant::now();
                    }
                }
                missing.retain(|&i| payloads[i].combined_proof.is_none());
                if missing.is_empty() {
                    return true;
                }
            }
            if work.is_over.load(Ordering::SeqCst) {
                return false;
            }
            if missing.len() == before {
                pause(500);
            }
        }
        true
    }

    /// Asks a node for the next blocks of a group. Returns whether any came.
    fn add_bodies(&self, peer: &Peer, wanted: &[Wanted], payloads: &mut Vec<Payload>) -> bool {
        let rest = &wanted[payloads.len()..];
        let mut hashes = Vec::with_capacity(rest.len());
        for one in rest {
            hashes.push(one.header.hash);
        }
        let first = rest[0].header.number;
        let (last, count) = (first + rest.len() as u64 - 1, rest.len() as u64);
        let (items, time, ahead) = self.ask_for(peer, What::Bodies, last, count, |id| {
            eth::ask_for(id, &hashes)
        });
        let is_answer = items.is_some();
        let items = items.unwrap_or_default();
        let is_empty = items.is_empty();
        let before = payloads.len();
        for (one, raw) in rest.iter().zip(items) {
            let body = match Body::decode(&raw) {
                Ok(body) => body,
                Err(_) => break,
            };
            let withdrawals = body.withdrawals.as_deref();
            // A wrong body must not make the block count as invalid.
            if !Node::fits(&one.header, &body.transactions, withdrawals) {
                break;
            }
            let header = &one.raw;
            payloads.push(Payload {
                hash: one.header.hash,
                parent_hash: one.header.parent_hash,
                number: one.header.number,
                block: Arc::new(encode_block(header, &body.transactions, withdrawals)),
                access_list: Vec::new(),
                listed: Vec::new(),
                combined_proof: None,
                made: Made {
                    transactions_root: Some(one.header.transactions_root),
                    ..Made::default()
                },
            });
        }
        let got = (payloads.len() - before) as u64;
        peer.note(What::Bodies, first, time, ahead, got, count);
        if got > 0 {
            peer.praise();
            return true;
        }
        // It may lack the block, but not if it has said that it has it.
        let (oldest, newest) = *lock(&peer.range);
        if is_answer && (!is_empty || oldest <= first && first <= newest) {
            peer.blame();
        }
        false
    }
}

/// A block that has to come from other nodes.
pub struct Wanted {
    pub header: Header,
    raw: Vec<u8>,
}

/// Fixed per-connection one-second budget. Charge small/empty lookups too.
/// Excess requests receive a zero-length prefix, never fabricated missing entries.
#[derive(Default)]
struct ServeBudget {
    since: Option<Instant>,
    spent: usize,
}

impl ServeBudget {
    fn available(&mut self) -> usize {
        if self
            .since
            .is_none_or(|t| t.elapsed() >= Duration::from_secs(1))
        {
            self.since = Some(Instant::now());
            self.spent = 0;
        }
        (4usize << 20).saturating_sub(self.spent)
    }

    fn charge(&mut self, bytes: usize) {
        self.spent = self.spent.saturating_add(bytes.max(256 << 10));
    }
}

/// Blocks that several threads get and one runs.
struct Work {
    group_size: usize,
    needs_proofs: bool,
    headers: Vec<Wanted>,
    /// The next group to get.
    next: AtomicUsize,
    /// How many groups have been run.
    done: AtomicUsize,
    is_over: AtomicBool,
    ready: Mutex<BTreeMap<usize, Vec<Payload>>>,
    /// When a block came last.
    last: Mutex<Instant>,
}

/// Whether a header with this number and hash can be the parent of the last of these.
fn fits_before(headers: &[Wanted], number: u64, hash: &Hash) -> bool {
    let after = match headers.last() {
        Some(one) => one.header.number,
        None => return true,
    };
    let does_fit = number.checked_add(1) == Some(after);
    if !does_fit {
        tell(&[format!("the block {} has a wrong number", to_hex(hash))]);
    }
    does_fit
}

/// The number of the block before the last of these, as far as anybody knows.
fn number_after(headers: &[Wanted]) -> u64 {
    match headers.last() {
        Some(one) => one.header.number.saturating_sub(1),
        None => u64::MAX,
    }
}

/// The number of the block with this hash, if it is here or at its place in `known`. The
/// next one has the number `after`.
fn number_of(shared: &Shared, known: &[Wanted], hash: &Hash, after: u64) -> Option<u64> {
    let place = known
        .first()
        .and_then(|one| after.checked_sub(one.header.number)?.checked_sub(1));
    let found = place
        .and_then(|place| known.get(place as usize))
        .filter(|one| one.header.hash == *hash);
    if let Some(one) = found {
        return Some(one.header.number);
    }
    shared.node().block(hash).map(|one| one.header.number)
}

/// Keeps the longer part of a chain of headers for the next try.
fn keep(kept: &mut Vec<Wanted>, new: Vec<Wanted>) {
    if new.len() >= kept.len() {
        *kept = new;
    }
}

/// Puts one among the nodes to call, if there is room for it.
fn add_contact(contacts: &mut Vec<Contact>, new: Contact) {
    for old in contacts.iter_mut() {
        if old.key == new.key {
            // The user may name one that was only found before.
            if new.is_fixed {
                old.is_fixed = true;
                old.address = new.address;
                old.next = new.next;
            }
            return;
        }
    }
    if !new.is_fixed {
        let ip = new.address.ip();
        let is_beside = |other: &Contact| net_of(&other.address.ip()) == net_of(&ip);
        if !is_near(&ip) && contacts.iter().filter(|other| is_beside(other)).count() >= MOST_BESIDE
        {
            return;
        }
        if contacts.len() >= MOST_CONTACTS {
            // One that couldn't be reached makes room.
            let place = contacts
                .iter()
                .position(|old| old.failures > 0 && !old.is_fixed && !old.is_called);
            match place {
                Some(place) => contacts.remove(place),
                None => return,
            };
        }
    }
    contacts.push(new);
}

/// Whether a call from an address is taken after these.
fn may_call(recent: &[(IpAddr, Instant)], address: &IpAddr) -> bool {
    let mut beside = 0;
    for (other, _) in recent {
        if is_same_computer(other, address) {
            return false;
        }
        beside += (net_of(other) == net_of(address)) as usize;
    }
    beside < MOST_BESIDE && recent.len() < MOST_RECENT
}

// Reading from a connection.

fn in_seconds(seconds: u64) -> Instant {
    Instant::now() + Duration::from_secs(seconds)
}

/// How long it is until then. If there is nothing left, this is an error.
fn time_until(end: Instant) -> std::io::Result<Duration> {
    let left = end.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(std::io::Error::new(ErrorKind::TimedOut, "it is too slow"));
    }
    Ok(left)
}

/// Reads so many bytes, all of which have to come until `end`.
fn read_in_time(stream: &mut TcpStream, out: &mut [u8], end: Instant) -> std::io::Result<()> {
    let mut done = 0;
    while done < out.len() {
        stream.set_read_timeout(Some(time_until(end)?))?;
        match stream.read(&mut out[done..]) {
            Ok(0) => return Err(broken("it has hung up")),
            Ok(count) => done += count,
            Err(error) if error.kind() == ErrorKind::Interrupted => (),
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return Err(broken("it was silent for too long"));
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// The same for writing.
fn write_in_time(stream: &mut TcpStream, bytes: &[u8], end: Instant) -> std::io::Result<()> {
    let mut done = 0;
    while done < bytes.len() {
        stream.set_write_timeout(Some(time_until(end)?))?;
        // On macOS the socket timeout can start again as the peer drains the
        // buffer. Recheck the message deadline between bounded writes.
        let part = &bytes[done..];
        match stream.write(&part[..part.len().min(32 * 1024)]) {
            Ok(0) => return Err(broken("it has hung up")),
            Ok(count) => done += count,
            Err(error) if error.kind() == ErrorKind::Interrupted => (),
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// A message of the handshake with its size before it.
fn read_handshake(stream: &mut TcpStream, end: Instant) -> std::io::Result<Vec<u8>> {
    let mut size = [0u8; 2];
    read_in_time(stream, &mut size, end)?;
    let length = u16::from_be_bytes(size) as usize;
    if length > MOST_HANDSHAKE {
        return Err(broken("its handshake is too long"));
    }
    let mut out = vec![0; 2 + length];
    out[..2].copy_from_slice(&size);
    read_in_time(stream, &mut out[2..], end)?;
    Ok(out)
}

fn read_message(
    stream: &mut TcpStream,
    receiver: &mut p2p::Receiver,
    end: Instant,
) -> std::io::Result<(u64, Vec<u8>)> {
    let mut start = [0u8; FRAME_START];
    read_in_time(stream, &mut start, end)?;
    let (size, rest) = receiver
        .open_start(&start)
        .ok_or(broken("its frame is wrong"))?;
    let mut frame = vec![0; rest];
    read_in_time(stream, &mut frame, end)?;
    receiver
        .open_rest(size, &frame)
        .ok_or(broken("its message is wrong"))
}

/// The kind of the error when a node has broken the rules, which it is told.
const AGAINST_RULES: ErrorKind = ErrorKind::InvalidData;

fn against_rules(what: &str) -> std::io::Error {
    std::io::Error::new(AGAINST_RULES, what)
}

/// The kind of the error when a node has enough others.
const FULL: ErrorKind = ErrorKind::ConnectionAborted;

fn refused(payload: &[u8]) -> std::io::Error {
    let why = match eth::read_reason(payload) {
        0 => "it was asked to",
        1 => "the connection failed",
        2 => "this node has broken the protocol",
        3 => "this node is of no use to it",
        4 => return std::io::Error::new(FULL, "it has enough others"),
        5 => "it is connected already",
        8 => "it stops",
        11 => "this node was silent for too long",
        _ => "it has a reason of its own",
    };
    broken(why)
}

// Answers to other nodes.

fn headers_for(shared: &Shared, request: &HeaderRequest) -> Vec<u8> {
    // Old ones come from the disk, so others get their turn in between.
    let mut turns = Turns::new(shared);
    let mut out = Vec::new();
    let mut at = match &request.start {
        Start::Hash(hash) => Some(*hash),
        Start::Number(number) => turns.node().at_number(*number),
    };
    let mut left = std::cmp::min(request.count, MOST_HEADERS);
    while let Some(hash) = at {
        let node = turns.node();
        let Some(known) = node.block(&hash) else {
            break;
        };
        if left == 0 || out.len() > MOST_ANSWER {
            break;
        }
        out.extend_from_slice(&known.header.encode(known.fork));
        left -= 1;
        let number = known.header.number;
        at = if request.skip == 0 && request.is_back {
            Some(known.header.parent_hash)
        } else {
            // Only the blocks of the chain have others after them.
            if node.at_number(number) != at {
                break;
            }
            let step = request.skip.saturating_add(1);
            let next = if request.is_back {
                number.checked_sub(step)
            } else {
                number.checked_add(step)
            };
            next.and_then(|number| node.at_number(number))
        };
    }
    out
}

/// Puts an item together for each block, until one isn't here or it gets too much.
fn items_for(
    shared: &Shared,
    hashes: &[Hash],
    most: usize,
    mut item: impl FnMut(&mut Node, &Hash) -> Option<Vec<u8>>,
) -> Vec<u8> {
    let mut out = Vec::new();
    for hash in hashes {
        // Others get their turn in between.
        match item(&mut shared.node_after_others(), hash) {
            Some(bytes) => out.extend_from_slice(&bytes),
            None => break,
        }
        if out.len() > most {
            break;
        }
    }
    out
}

fn bodies_for(shared: &Shared, hashes: &[Hash]) -> Vec<u8> {
    items_for(shared, hashes, MOST_ANSWER, |node, hash| {
        let stored = node.body(hash).ok()??;
        let body = decode_block(&stored.block).ok()?;
        let body = Body {
            transactions: body.transactions,
            withdrawals: body.withdrawals,
        };
        Some(body.encode())
    })
}

/// Blocks without a list get an empty string.
fn access_lists_for(shared: &Shared, hashes: &[Hash], most: usize) -> Vec<u8> {
    items_for(shared, hashes, most, |node, hash| {
        match node.access_list(hash) {
            Ok(list) if !list.is_empty() => Some(list),
            _ => Some(vec![0x80]),
        }
    })
}

/// The receipts of blocks, without those of the first block before `first`. If
/// `can_split`, the last block can have only a part of its receipts, which the first
/// value says.
fn receipts_for(shared: &Shared, hashes: &[Hash], first: u64, can_split: bool) -> (bool, Vec<u8>) {
    let mut out = Vec::new();
    let mut skipped = first as usize;
    for hash in hashes {
        let receipts = match shared.node_after_others().receipts(hash) {
            Ok(Some(receipts)) => receipts,
            _ => break,
        };
        let mut items = Vec::new();
        for receipt in receipts.iter().skip(skipped) {
            if can_split && out.len() + items.len() > MOST_ANSWER {
                out.extend_from_slice(&eth::list(&items));
                return (true, out);
            }
            items.extend_from_slice(&receipt.encode_for_peers());
        }
        skipped = 0;
        out.extend_from_slice(&eth::list(&items));
        if out.len() > MOST_ANSWER {
            break;
        }
    }
    (false, out)
}

/// Without blobs, transactions are hardly ever as long as this.
fn has_frames_and_blobs(kind: u8, size: usize) -> bool {
    kind == 6 && size > 131_072
}

fn transactions_for(shared: &Shared, peer: &Peer, hashes: &[Hash]) -> Vec<u8> {
    let node = shared.node();
    let mut out = Vec::new();
    for hash in hashes {
        if let Some(raw) = node.whole_transaction(hash) {
            if peer.agreed.eth >= 72 && raw.first() == Some(&3) {
                continue;
            }
            peer.remember(hash);
            if has_frames_and_blobs(raw[0], raw.len()) {
                *lock(&peer.given) = Some(Instant::now());
            }
            eth::put_transaction(&mut out, &raw);
        }
        if out.len() > MOST_ANSWER {
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_proof_lookups_also_consume_the_serving_budget() {
        let mut budget = ServeBudget::default();
        assert_eq!(budget.available(), 4 << 20);
        budget.charge(2 << 20);
        for _ in 0..8 {
            budget.charge(0);
        }
        assert_eq!(budget.available(), 0);
        budget.charge(1 << 20);
        assert_eq!(budget.available(), 0);
        budget.since = Some(Instant::now() - Duration::from_secs(2));
        assert_eq!(budget.available(), 4 << 20);
    }

    fn contact(number: usize, ip: &str, is_fixed: bool) -> Contact {
        let mut key = [0; 64];
        key[..8].copy_from_slice(&number.to_be_bytes());
        let address = SocketAddr::new(ip.parse().unwrap(), 30303);
        Contact::new(key, address, is_fixed, true)
    }

    #[test]
    fn few_contacts_from_one_network() {
        let mut contacts = Vec::new();
        let mut number = 0;
        for (net, most) in [
            ("8.8.8.", MOST_BESIDE),
            ("8.8.9.", MOST_BESIDE),
            ("::ffff:8.8.9.", 0),
            ("2001:db8:0:1:", MOST_BESIDE),
            // Everybody gets many such networks at once.
            ("2001:db8:0:2:5:", 0),
            ("2001:db9:0:2:5:", MOST_BESIDE),
            ("10.1.2.", 50),
            ("fd00::", 50),
        ] {
            let before = contacts.len();
            for i in 1..=50 {
                number += 1;
                let ip = if net.starts_with("2001") {
                    format!("{net}:{i}")
                } else {
                    format!("{net}{i}")
                };
                add_contact(&mut contacts, contact(number, &ip, false));
            }
            assert_eq!(contacts.len() - before, most, "{net}");
        }
        // The user can name as many as they want, also one that is there.
        for i in 0..20 {
            add_contact(&mut contacts, contact(1000 + i, "8.8.8.8", true));
        }
        let count = contacts.len();
        add_contact(&mut contacts, contact(1, "9.9.9.9", true));
        assert_eq!(contacts.len(), count);
        assert!(contacts[0].is_fixed && contacts[0].address.ip().to_string() == "9.9.9.9");
    }

    /// One network can't take all calls for itself, and one computer has only one.
    #[test]
    fn few_calls_from_one_network() {
        let mut recent = Vec::new();
        for (net, most) in [
            ("8.8.8.", MOST_BESIDE),
            ("::ffff:8.8.8.", 0),
            ("8.8.9.", MOST_BESIDE),
            ("2001:db8:0:1::", 1),
            ("2001:db8:0:1:5::", 0),
            ("2001:db8:0:2::", 1),
        ] {
            let mut count = 0;
            for i in 1..=50 {
                let address: IpAddr = format!("{net}{i}").parse().unwrap();
                for _ in 0..2 {
                    if may_call(&recent, &address) {
                        recent.push((address, Instant::now()));
                        count += 1;
                    }
                }
            }
            assert_eq!(count, most, "{net}");
        }
    }

    #[test]
    fn kinds_of_addresses() {
        for (address, is_known, is_strange) in [
            ("8.8.8.8", false, false),
            ("127.0.0.1", true, false),
            ("::ffff:127.0.0.1", true, false),
            ("10.1.2.3", true, false),
            ("100.63.0.1", false, false),
            ("100.64.0.1", true, false),
            ("100.127.9.9", true, false),
            ("169.254.1.1", true, false),
            ("0.0.0.0", false, true),
            ("::ffff:0.0.0.0", false, true),
            ("0.1.2.3", false, true),
            ("224.0.0.1", false, true),
            ("::ffff:239.1.2.3", false, true),
            ("255.255.255.255", false, true),
            ("192.0.2.7", false, true),
            ("203.0.113.5", false, true),
            ("198.19.0.1", false, true),
            ("198.20.0.1", false, false),
            ("::", false, true),
            ("::1", true, false),
            ("fd00::1", true, false),
            ("fe80::1", true, false),
            ("ff02::1", false, true),
            ("2001:db8::1", false, true),
            ("2002:7f00:1::", false, true),
            ("2a01:4f8::1", false, false),
            ("2001:4860::1", false, false),
        ] {
            let ip: IpAddr = address.parse().unwrap();
            assert_eq!(
                (is_near(&ip), is_special(&ip)),
                (is_known, is_strange),
                "{address}"
            );
        }
    }

    #[test]
    fn a_lock_can_take_too_long() {
        let mutex = Mutex::new(());
        assert!(lock_within(&mutex, 0).is_some());
        let _held = lock(&mutex);
        let start = Instant::now();
        assert!(lock_within(&mutex, 50).is_none());
        assert!(start.elapsed().as_millis() < 1000);
    }

    #[test]
    fn contacts_that_fail_make_room() {
        let mut contacts = Vec::new();
        for number in 0..MOST_CONTACTS + 5 {
            add_contact(&mut contacts, contact(number, "10.0.0.1", false));
        }
        assert_eq!(contacts.len(), MOST_CONTACTS);
        contacts[7].failures = 1;
        add_contact(&mut contacts, contact(5000, "10.0.0.1", false));
        add_contact(&mut contacts, contact(5001, "10.0.0.1", false));
        assert_eq!(contacts.len(), MOST_CONTACTS);
        assert!(contacts[MOST_CONTACTS - 1].key == contact(5000, "10.0.0.1", false).key);
        add_contact(&mut contacts, contact(5002, "10.0.0.1", true));
        assert_eq!(contacts.len(), MOST_CONTACTS + 1);
    }

    /// The time is for the whole message, also if the other side takes a little of it now and
    /// then.
    #[test]
    fn a_message_has_one_limit() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let mut stream = TcpStream::connect(address).unwrap();
        let (mut other, _) = listener.accept().unwrap();
        let reader = thread::spawn(move || {
            let mut some = vec![0; 100_000];
            while other.read(&mut some).unwrap_or(0) > 0 {
                pause(20);
            }
        });
        let start = Instant::now();
        let end = start + Duration::from_millis(500);
        let result = write_in_time(&mut stream, &vec![1; 64 << 20], end);
        assert!(result.is_err());
        assert!(start.elapsed() < Duration::from_millis(1500));
        drop(stream);
        reader.join().unwrap();
    }
}
