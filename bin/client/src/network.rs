// The connections to other execution clients: calling them and being called,
// answering their questions, passing transactions on, and getting the blocks that
// the consensus client wants and this node doesn't have.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chain::{Config, Header, decode_block, encode_block};
use engine::Payload;
use hashes::keccak256;
use json::to_hex;
use node::{Forks, Neighbor, Node, Status as BlockStatus, has_right_proofs};
use p2p::eth::{self, Agreed, Body, ForkId, HeaderRequest, Hello, Start, Status};
use p2p::snap::{self, AccountRequest, NodeRequest, SlotRequest};
use p2p::{FRAME_START, Key, MOST_HANDSHAKE, MOST_MESSAGE, Opening, PublicKey, Random, Record};

use crate::{Shared, serve, sync, tell};

type Hash = [u8; 32];

const MOST_PEERS: usize = 50;
/// How many of them this node calls itself.
const MOST_CALLED: usize = 25;
/// How many of those may be nodes that don't say that they are in the newest fork. They may
/// be behind, or never have heard of it.
const MOST_OLD: usize = 5;
/// After how many seconds a node is called again that had enough others.
const FULL_WAIT: u64 = 40;
/// How many it knows to call.
const MOST_CONTACTS: usize = 1000;
/// For how many seconds another node may stay silent.
const PATIENCE: u64 = 60;
const PING_SECONDS: u64 = 15;
/// How often other nodes are noted for the next start, and how many.
const NOTE_SECONDS: u64 = 3;
const MOST_NAMES: usize = 200;
/// How long an answer may take, in milliseconds.
const ANSWER_TIME: u64 = 15_000;
/// How many seconds have to be between two calls from one address, as in geth.
const CALL_AGAIN: u64 = 30;
/// How many calls are taken in that time.
const MOST_RECENT: usize = 1000;
/// After so many bad or missing answers a node has to go.
const MOST_TROUBLE: usize = 3;

/// The most that goes into one answer.
const MOST_HEADERS: u64 = 1024;
const MOST_ITEMS: usize = 1024;
const MOST_ANSWER: usize = 2 << 20;

/// How many headers, and the blocks of how many, are asked for at once.
const HEADERS_AT_ONCE: u64 = 512;
const BODIES_AT_ONCE: usize = 64;
/// How many of those groups are on their way or wait to be run.
const MOST_GROUPS: usize = 16;
const FETCHERS: usize = 8;
/// How many transactions of others are remembered for each of them.
const MOST_REMEMBERED: usize = 20_000;

// Why a connection ends.
const USELESS: u64 = 3;
const TOO_MANY: u64 = 4;
const ALREADY: u64 = 5;

/// What this node sends on a connection.
struct Line {
    stream: TcpStream,
    sender: p2p::Sender,
}

pub struct Peer {
    pub key: PublicKey,
    name: String,
    agreed: Agreed,
    line: Mutex<Line>,
    /// The number of its newest block.
    newest: AtomicUsize,
    /// The requests that wait for an answer, and the answers that have come.
    answers: Mutex<BTreeMap<u64, Option<Vec<u8>>>>,
    trouble: AtomicUsize,
    is_gone: AtomicBool,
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

/// Whether an address is in the same computer or network.
fn is_near(address: &IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            address.is_loopback() || address.is_private() || address.is_link_local()
        }
        IpAddr::V6(address) => address.is_loopback(),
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
    fn send(&self, kind: u64, payload: &[u8]) -> bool {
        if payload.len() + 16 > MOST_MESSAGE {
            return false;
        }
        let number = match self.agreed.number_of(kind) {
            Some(number) => number,
            None => return false,
        };
        let mut line = lock(&self.line);
        let frame = line.sender.seal(number, payload);
        if line.stream.write_all(&frame).is_err() {
            drop(line);
            self.leave();
            return false;
        }
        true
    }

    fn leave(&self) {
        if !self.is_gone.swap(true, Ordering::SeqCst) {
            let _ = lock(&self.line).stream.shutdown(Shutdown::Both);
        }
    }

    fn is_here(&self) -> bool {
        !self.is_gone.load(Ordering::SeqCst)
    }

    /// Counts a bad or missing answer.
    pub fn blame(&self) {
        if self.trouble.fetch_add(1, Ordering::SeqCst) + 1 >= MOST_TROUBLE {
            let _ = self.send(eth::DISCONNECT, &eth::reason(USELESS));
            self.leave();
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
        let id = network.next_request.fetch_add(1, Ordering::SeqCst) as u64;
        lock(&self.answers).insert(id, None);
        let mut found = None;
        if self.send(kind, &payload(id)) {
            let start = Instant::now();
            while self.is_here() && (start.elapsed().as_millis() as u64) < ANSWER_TIME {
                if matches!(lock(&self.answers).get(&id), Some(Some(_))) {
                    break;
                }
                pause(2);
            }
        }
        if let Some(Some(answer)) = lock(&self.answers).remove(&id) {
            found = Some(answer);
        }
        found
    }

    fn remember(&self, hash: &Hash) -> bool {
        let mut has = lock(&self.has);
        if has.len() >= MOST_REMEMBERED {
            has.clear();
        }
        has.insert(*hash)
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
        let mut contacts = lock(&self.contacts);
        let is_known = contacts.iter().any(|contact| contact.key == new.key);
        // Some nodes only tell others where nodes are.
        let is_able = new.address.port() != 0 && new.key != self.key.public;
        if is_able && !is_known && contacts.len() < MOST_CONTACTS {
            contacts.push(new);
        }
    }

    /// Adds the node with this record, at `ip`, if it has the same chain.
    pub fn add_record(&self, record: &Record, ip: &IpAddr) {
        if let Some(fork) = &record.fork {
            if self.has_fork(fork) && record.tcp != 0 {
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
        prepare(&stream)?;
        let opening = Opening::new(&self.key, key, &mut lock(&self.random))
            .ok_or(broken("it has no valid key"))?;
        stream.write_all(&opening.message)?;
        let answer = read_handshake(&mut stream)?;
        let session = opening
            .finish(&self.key, &answer, &mut lock(&self.random))
            .ok_or(broken("its handshake is wrong"))?;
        self.talk(shared, stream, session, key, true)
    }

    fn take_call(&self, shared: &Shared, mut stream: TcpStream) -> std::io::Result<()> {
        prepare(&stream)?;
        let message = read_handshake(&mut stream)?;
        let taken = p2p::accept(&self.key, &message, &mut lock(&self.random));
        let (key, answer, session) = taken.ok_or(broken("its handshake is wrong"))?;
        stream.write_all(&answer)?;
        self.talk(shared, stream, session, &key, false)
    }

    /// Runs a connection until it ends.
    fn talk(
        &self,
        shared: &Shared,
        mut stream: TcpStream,
        session: p2p::Session,
        key: &PublicKey,
        was_called: bool,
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
        let hello = Hello::encode(&node::client_name(), versions, self.port, &self.key.public);
        line.stream
            .write_all(&line.sender.seal(eth::HELLO, &hello))?;
        let (kind, payload) = read_message(&mut stream, &mut receiver)?;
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
            let _ = line.stream.write_all(&frame);
            Err(broken(why))
        };
        let agreed = match hello.agreed(versions) {
            Some(agreed) => agreed,
            None => return say_goodbye(USELESS, "it speaks no version of eth from 69 to 71"),
        };
        let peers = self.peers();
        if peers.iter().any(|peer| peer.key == *key) {
            return say_goodbye(ALREADY, "it is connected already");
        }
        if peers.len() >= MOST_PEERS {
            return say_goodbye(TOO_MANY, "there are enough others");
        }

        let own = self.status(shared, agreed.eth);
        line.stream
            .write_all(&line.sender.seal(eth::STATUS, &own.encode()))?;
        let status = loop {
            let (kind, payload) = read_message(&mut stream, &mut receiver)?;
            match kind {
                eth::STATUS => {
                    break Status::decode(&payload).map_err(|_| broken("its status is wrong"))?;
                }
                eth::DISCONNECT => return Err(refused(&payload)),
                eth::PING => line
                    .stream
                    .write_all(&line.sender.seal(eth::PONG, &[0xc0]))?,
                _ => return Err(broken("it doesn't start with its status")),
            }
        };
        if status.network != own.network || status.first != own.first {
            return Err(broken("it is in another network"));
        }
        if !self.forks.has(&status.fork) {
            return Err(broken("it has other forks"));
        }

        let peer = Arc::new(Peer {
            key: *key,
            name: hello.name,
            agreed,
            line: Mutex::new(line),
            newest: AtomicUsize::new(status.newest as usize),
            answers: Mutex::new(BTreeMap::new()),
            trouble: AtomicUsize::new(0),
            is_gone: AtomicBool::new(false),
            was_called,
            address: stream.peer_addr()?,
            own_address: stream.local_addr()?,
            has: Mutex::new(BTreeSet::new()),
            given: Mutex::new(None),
        });
        {
            let mut peers = lock(&self.peers);
            if peers.iter().any(|other| other.key == *key) {
                return Err(broken("it is connected already"));
            }
            peers.push(Arc::clone(&peer));
            shared.node().peers = neighbors(&peers);
        }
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
        drop(peers);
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
        let wrong = |_| broken("it has sent a wrong message");
        while peer.is_here() {
            let (number, payload) = read_message(stream, receiver)?;
            let kind = peer
                .agreed
                .kind_of(number)
                .ok_or(broken("it has sent a message that it can't have"))?;
            match kind {
                eth::DISCONNECT => return Err(refused(&payload)),
                eth::PING => {
                    peer.send(eth::PONG, &[0xc0]);
                }
                eth::HEADERS
                | eth::BODIES
                | eth::RECEIPTS
                | eth::ACCESS_LISTS
                | snap::ACCOUNTS
                | snap::SLOTS
                | snap::CODES
                | snap::NODES => {
                    let id = eth::answer_id(&payload).map_err(wrong)?;
                    if let Some(answer) = lock(&peer.answers).get_mut(&id) {
                        *answer = Some(payload);
                    }
                }
                eth::RANGE => {
                    let (_, newest) = eth::read_range(&payload).map_err(wrong)?;
                    peer.newest.store(newest as usize, Ordering::SeqCst);
                }
                eth::GET_HEADERS => {
                    let (id, request) = HeaderRequest::decode(&payload).map_err(wrong)?;
                    let items = headers_for(shared, &request);
                    peer.send(eth::HEADERS, &eth::answer(id, &items));
                }
                eth::GET_BODIES => {
                    let (id, hashes) = eth::read_ask_for(&payload, MOST_ITEMS).map_err(wrong)?;
                    let items = bodies_for(shared, &hashes);
                    peer.send(eth::BODIES, &eth::answer(id, &items));
                }
                eth::GET_RECEIPTS => {
                    let version = peer.agreed.eth;
                    let asked = eth::read_ask_for_receipts(&payload, version, MOST_ITEMS);
                    let (id, first, hashes) = asked.map_err(wrong)?;
                    let (is_partial, items) = receipts_for(shared, &hashes, first, version >= 70);
                    let answer = eth::answer_receipts(id, version, is_partial, &items);
                    peer.send(eth::RECEIPTS, &answer);
                }
                eth::GET_ACCESS_LISTS => {
                    let (id, hashes) = eth::read_ask_for(&payload, MOST_ITEMS).map_err(wrong)?;
                    let items = access_lists_for(shared, &hashes, MOST_ANSWER);
                    peer.send(eth::ACCESS_LISTS, &eth::answer(id, &items));
                }
                snap::GET_ACCOUNTS => {
                    let (id, request) = AccountRequest::decode(&payload).map_err(wrong)?;
                    let turn = lock(&self.serving);
                    let (accounts, proof) = serve::accounts(shared, &request).unwrap_or_default();
                    drop(turn);
                    let answer = snap::answer_accounts(id, &accounts, &proof);
                    peer.send(snap::ACCOUNTS, &answer);
                }
                snap::GET_SLOTS => {
                    let (id, request) = SlotRequest::decode(&payload, MOST_ITEMS).map_err(wrong)?;
                    let turn = lock(&self.serving);
                    let (slots, proof) = serve::slots(shared, &request).unwrap_or_default();
                    drop(turn);
                    peer.send(snap::SLOTS, &snap::answer_slots(id, &slots, &proof));
                }
                snap::GET_CODES => {
                    let (id, hashes, most) =
                        snap::read_by_hash(&payload, MOST_ITEMS).map_err(wrong)?;
                    let turn = lock(&self.serving);
                    let codes = serve::codes(shared, &hashes, most);
                    drop(turn);
                    peer.send(snap::CODES, &snap::answer_strings(id, &codes));
                }
                snap::GET_NODES => {
                    let (id, request) = NodeRequest::decode(&payload, MOST_ITEMS).map_err(wrong)?;
                    let turn = lock(&self.serving);
                    let nodes = serve::nodes(shared, &request);
                    drop(turn);
                    peer.send(snap::NODES, &snap::answer_strings(id, &nodes));
                }
                snap::GET_LISTS => {
                    let (id, hashes, most) =
                        snap::read_by_hash(&payload, MOST_ITEMS).map_err(wrong)?;
                    let most = std::cmp::min(most, MOST_ANSWER as u64) as usize;
                    let items = access_lists_for(shared, &hashes, most);
                    peer.send(snap::LISTS, &eth::answer(id, &items));
                }
                eth::NEW_TRANSACTIONS => {
                    let announced = eth::read_announcement(&payload).map_err(wrong)?;
                    self.want(shared, peer, &announced);
                }
                eth::GET_TRANSACTIONS => {
                    let (id, hashes) = eth::read_ask_for(&payload, MOST_ITEMS).map_err(wrong)?;
                    let items = transactions_for(shared, peer, &hashes);
                    peer.send(eth::POOLED_TRANSACTIONS, &eth::answer(id, &items));
                }
                eth::TRANSACTIONS | eth::POOLED_TRANSACTIONS => {
                    let is_answer = kind == eth::POOLED_TRANSACTIONS;
                    let sent = eth::transactions(&payload, is_answer).map_err(wrong)?;
                    if !take_transactions(shared, peer, sent) {
                        return Err(broken("it has sent blobs with wrong proofs"));
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Asks for announced transactions that this node doesn't have.
    fn want(&self, shared: &Shared, peer: &Peer, announced: &[(u8, usize, Hash)]) {
        for (_, _, hash) in announced {
            peer.remember(hash);
        }
        let mut wanted = Vec::new();
        {
            let node = shared.node();
            if node.is_behind {
                return;
            }
            for (_, size, hash) in announced.iter().take(MOST_ITEMS) {
                let is_here = node.waiting_transaction(hash).is_some()
                    || node.find_transaction(hash).is_some();
                if !is_here {
                    wanted.push((*size, *hash));
                }
            }
        }
        // Blobs are large, and other nodes leave out what doesn't fit in an answer.
        let (mut part, mut part_size) = (Vec::new(), 0usize);
        for (size, hash) in wanted {
            part.push(hash);
            part_size = part_size.saturating_add(size);
            if part.len() == 256 || part_size >= MOST_ANSWER / 2 {
                self.ask_for_transactions(peer, &part);
                part.clear();
                part_size = 0;
            }
        }
        if !part.is_empty() {
            self.ask_for_transactions(peer, &part);
        }
    }

    fn ask_for_transactions(&self, peer: &Peer, hashes: &[Hash]) {
        let id = self.next_request.fetch_add(1, Ordering::SeqCst) as u64;
        peer.send(eth::GET_TRANSACTIONS, &eth::ask_for(id, hashes));
    }

    // Other nodes to call.

    /// Calls other nodes, keeps the connections alive, and tells the others of new
    /// transactions and blocks.
    pub fn manage(self: Arc<Network>, shared: Arc<Shared>, path: &str) {
        let mut last_ping = Instant::now();
        let mut last_note = Instant::now();
        let mut noted = String::new();
        let mut last_head = 0;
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
            let (fresh, oldest, head, hash, to_call) = {
                let mut node = shared.node();
                let fresh = node.take_fresh();
                let to_call = node.to_call.replace(Vec::new());
                let head = node.head_header();
                (fresh, node.oldest(), head.number, head.hash, to_call)
            };
            for name in &to_call.unwrap_or_default() {
                if let Some((key, address, _)) = read_name(name) {
                    self.add_contact(Contact::new(key, address, true, true));
                }
            }
            for peer in &peers {
                let mut new = Vec::new();
                let is_picky = lock(&self.picky).contains(&peer.key);
                for transaction in &fresh {
                    if is_picky && has_frames_and_blobs(transaction.0, transaction.1) {
                        continue;
                    }
                    if peer.remember(&transaction.2) {
                        new.push(*transaction);
                    }
                }
                for part in new.chunks(MOST_ITEMS) {
                    peer.send(eth::NEW_TRANSACTIONS, &eth::announce(part));
                }
            }
            // Once in an epoch, as the version 69 has it.
            if head >= last_head + 32 {
                last_head = head;
                for peer in &peers {
                    peer.send(eth::RANGE, &eth::range(oldest, head, &hash));
                }
            }
            pause(200);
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
            if count >= MOST_CALLED {
                break;
            }
            if contact.is_called || contact.next > Instant::now() {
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
                if recent.iter().any(|(other, _)| *other == address) || recent.len() >= MOST_RECENT
                {
                    continue;
                }
                recent.push((address, Instant::now()));
            }
            if open.fetch_add(1, Ordering::SeqCst) >= 2 * MOST_PEERS {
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
            let mut headers = match self.headers_before(&shared, &target, &[], most) {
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
        let path = match shared.node_after_others().end_parts() {
            Ok(path) => path,
            Err(problem) => {
                tell(&[problem]);
                return None;
            }
        };
        sync::sync_file(&path);
        let started = shared.node().start_from(&hash);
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

    /// Any of the others, not always the same.
    fn any_peer(&self, newest: u64) -> Option<Arc<Peer>> {
        let peers = self.peers();
        let mut able = Vec::new();
        for peer in &peers {
            if peer.is_here() && peer.newest.load(Ordering::SeqCst) as u64 >= newest {
                able.push(Arc::clone(peer));
            }
        }
        // What they say of themselves may be old.
        if able.is_empty() {
            able = peers;
        }
        self.one_of(able)
    }

    fn one_of(&self, mut able: Vec<Arc<Peer>>) -> Option<Arc<Peer>> {
        if able.is_empty() {
            return None;
        }
        let turn = self.next_request.fetch_add(1, Ordering::SeqCst);
        let index = turn % able.len();
        Some(able.swap_remove(index))
    }

    /// The headers from the first unknown block up to the target, from the oldest on, or the
    /// last ones if there are more than `most`. `known` are headers that are here already,
    /// from the oldest on.
    pub fn headers_before(
        &self,
        shared: &Shared,
        target: &Hash,
        known: &[Wanted],
        most: usize,
    ) -> Option<Vec<Wanted>> {
        let mut out: Vec<Wanted> = Vec::new();
        let mut next = *target;
        let mut failures = 0;
        let mut told = Instant::now();
        loop {
            let peer = self.any_peer(0)?;
            let request = HeaderRequest {
                start: Start::Hash(next),
                count: HEADERS_AT_ONCE,
                skip: 0,
                is_back: true,
            };
            let answer = peer.ask(self, eth::GET_HEADERS, |id| request.encode(id));
            let items = answer.and_then(|answer| eth::read_answer(&answer).ok());
            let before = out.len();
            for raw in items.unwrap_or_default() {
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
                if out
                    .last()
                    .is_some_and(|one| one.header.number != number.wrapping_add(1))
                {
                    tell(&[format!("the block {} has a wrong number", to_hex(&next))]);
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
                // Where this one's parent has to be among the known ones.
                let place = known
                    .first()
                    .and_then(|one| number.checked_sub(one.header.number)?.checked_sub(1));
                let mut before = place
                    .and_then(|place| known.get(place as usize))
                    .map(|one| &one.header)
                    .filter(|header| header.hash == parent)
                    .map(|header| header.number);
                if before.is_none() {
                    before = shared.node().block(&parent).map(|one| one.header.number);
                }
                if let Some(before) = before {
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
            if out.len() == before {
                // A node that doesn't have the block may be behind itself.
                failures += 1;
                if failures > 10 {
                    return None;
                }
                pause(200);
            } else {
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
        let groups = count.div_ceil(BODIES_AT_ONCE);
        let work = Arc::new(Work {
            headers,
            next: AtomicUsize::new(0),
            done: AtomicUsize::new(0),
            is_over: AtomicBool::new(false),
            ready: Mutex::new(BTreeMap::new()),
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
                if start.elapsed().as_secs() > 120 {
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
                let problem = match status {
                    BlockStatus::Valid => None,
                    BlockStatus::Waiting => Some(String::from("has no known parent")),
                    BlockStatus::Invalid { reason, .. } => Some(format!("is invalid: {reason}")),
                    BlockStatus::Failed(problem) => Some(problem),
                };
                if let Some(problem) = problem {
                    tell(&[format!("block {number} {} {problem}", to_hex(&hash[..4]))]);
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
            let first = group * BODIES_AT_ONCE;
            if first >= work.headers.len() {
                return;
            }
            while group >= work.done.load(Ordering::SeqCst) + MOST_GROUPS {
                if work.is_over.load(Ordering::SeqCst) {
                    return;
                }
                pause(5);
            }
            let end = std::cmp::min(first + BODIES_AT_ONCE, work.headers.len());
            let wanted = &work.headers[first..end];
            let mut payloads = Vec::with_capacity(wanted.len());
            while payloads.len() < wanted.len() {
                if work.is_over.load(Ordering::SeqCst) {
                    return;
                }
                if !self.add_bodies(wanted, &mut payloads) {
                    pause(500);
                }
            }
            lock(&work.ready).insert(group, payloads);
        }
    }

    /// Asks one of the others for the next blocks of a group. Returns whether any came.
    fn add_bodies(&self, wanted: &[Wanted], payloads: &mut Vec<Payload>) -> bool {
        let rest = &wanted[payloads.len()..];
        let mut hashes = Vec::with_capacity(rest.len());
        for one in rest {
            hashes.push(one.header.hash);
        }
        let peer = match self.any_peer(rest[rest.len() - 1].header.number) {
            Some(peer) => peer,
            None => return false,
        };
        let answer = peer.ask(self, eth::GET_BODIES, |id| eth::ask_for(id, &hashes));
        let items = answer.and_then(|answer| eth::read_answer(&answer).ok());
        let before = payloads.len();
        for (one, raw) in rest.iter().zip(items.unwrap_or_default()) {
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
                block: encode_block(header, &body.transactions, withdrawals),
                access_list: Vec::new(),
                listed: Vec::new(),
            });
        }
        if payloads.len() == before {
            peer.blame();
            return false;
        }
        peer.praise();
        true
    }
}

/// A block that has to come from other nodes.
pub struct Wanted {
    pub header: Header,
    raw: Vec<u8>,
}

/// Blocks that several threads get and one runs.
struct Work {
    headers: Vec<Wanted>,
    /// The next group to get.
    next: AtomicUsize,
    /// How many groups have been run.
    done: AtomicUsize,
    is_over: AtomicBool,
    ready: Mutex<BTreeMap<usize, Vec<Payload>>>,
}

// Reading from a connection.

fn prepare(stream: &TcpStream) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(PATIENCE)))?;
    stream.set_write_timeout(Some(Duration::from_secs(PATIENCE)))?;
    stream.set_nodelay(true)
}

/// A message of the handshake with its size before it.
fn read_handshake(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut size = [0u8; 2];
    stream.read_exact(&mut size)?;
    let length = u16::from_be_bytes(size) as usize;
    if length > MOST_HANDSHAKE {
        return Err(broken("its handshake is too long"));
    }
    let mut out = vec![0; 2 + length];
    out[..2].copy_from_slice(&size);
    stream.read_exact(&mut out[2..])?;
    Ok(out)
}

fn read_message(
    stream: &mut TcpStream,
    receiver: &mut p2p::Receiver,
) -> std::io::Result<(u64, Vec<u8>)> {
    let mut start = [0u8; FRAME_START];
    stream.read_exact(&mut start)?;
    let (size, rest) = receiver
        .open_start(&start)
        .ok_or(broken("its frame is wrong"))?;
    let mut frame = vec![0; rest];
    stream.read_exact(&mut frame)?;
    receiver
        .open_rest(size, &frame)
        .ok_or(broken("its message is wrong"))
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
    let node = shared.node();
    let mut out = Vec::new();
    let mut at = match &request.start {
        Start::Hash(hash) => Some(*hash),
        Start::Number(number) => node.at_number(*number),
    };
    let mut left = std::cmp::min(request.count, MOST_HEADERS);
    while let Some(known) = at.and_then(|hash| node.block(&hash)) {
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
        match item(&mut shared.node(), hash) {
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
    items_for(shared, hashes, most, |node, hash| match node.body(hash) {
        Ok(Some(stored)) if !stored.access_list.is_empty() => Some(stored.access_list),
        _ => Some(vec![0x80]),
    })
}

/// The receipts of blocks, without those of the first block before `first`. If
/// `can_split`, the last block can have only a part of its receipts, which the first
/// value says.
fn receipts_for(shared: &Shared, hashes: &[Hash], first: u64, can_split: bool) -> (bool, Vec<u8>) {
    let mut out = Vec::new();
    let mut skipped = first as usize;
    for hash in hashes {
        let receipts = match shared.node().receipts(hash) {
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

/// Takes transactions into the pool. Returns whether the proofs of all blobs are
/// right.
fn take_transactions(shared: &Shared, peer: &Peer, transactions: Vec<Vec<u8>>) -> bool {
    for raw in transactions {
        let offered = {
            let mut node = shared.node();
            if node.is_behind {
                return true;
            }
            node.offer_transaction(&raw, false)
        };
        // Many aren't valid here any more, or not yet.
        match offered {
            Ok(Some(hash)) => {
                peer.remember(&hash);
            }
            Ok(None) => {
                // The node can do something else during this.
                if !has_right_proofs(&raw) {
                    return false;
                }
                if let Ok(Some(hash)) = shared.node().offer_transaction(&raw, true) {
                    peer.remember(&hash);
                }
            }
            Err(_) => {}
        }
    }
    true
}
