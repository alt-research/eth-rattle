// Finds other nodes, as Node Discovery v4 has it: a table of nodes by their distance
// to this one, whose nearest are asked for more. Those whose record says that they
// have the same chain are handed on, to be called.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hashes::keccak256;
use node::Node;
use p2p::discovery::{Found, MOST_PACKET, NODES_IN_PACKET, Packet, Place, Signed};
use p2p::discovery::{make_record, read_record};
use p2p::{PublicKey, Random};

use crate::network::{Contact, Network};
use crate::{Shared, tell};

type Hash = [u8; 32];

/// How many nodes are kept for each distance.
const BUCKET_SIZE: usize = 16;
/// How many nodes an answer has.
const MOST_NODES: usize = 16;
/// How many nodes are asked for more at once.
const ASKED_AT_ONCE: usize = 3;
/// How long a packet counts, in seconds.
const LIFETIME: u64 = 20;
/// After so many missing answers in a row, a node is forgotten.
const MOST_FAILURES: u32 = 3;
/// How many nodes are tried that haven't answered yet.
const MOST_TRIED: usize = 500;
/// This many known nodes with the same chain are enough.
const ENOUGH: usize = 100;

// Times in milliseconds.

/// How long an answer may take.
const ANSWER_TIME: u64 = 1500;
/// For how long a node that has answered is known to be there.
const PROOF_TIME: u64 = 12 * 3_600_000;
/// How often each node in the table has to answer.
const CHECK_TIME: u64 = 300_000;
/// How often nodes are asked for more, at first and once there are enough.
const SEARCH_TIME: u64 = 500;
const CALM_SEARCH_TIME: u64 = 20_000;
/// How often silent nodes are looked for.
const ROUND_TIME: u64 = 500;
/// How often this node's record is made again.
const RECORD_TIME: u64 = 60_000;

/// Whether so many milliseconds have passed.
fn is_past(since: Instant, milliseconds: u64) -> bool {
    since.elapsed().as_millis() as u64 > milliseconds
}

struct Entry {
    place: Place,
    /// The hash of its key, which gives its distance.
    id: Hash,
    /// The last answer to a ping.
    answered: Option<Instant>,
    /// The ping that waits for an answer.
    ping: Option<(Hash, Instant)>,
    failures: u32,
    /// The request for its record.
    request: Option<Hash>,
    has_record: bool,
    /// When it was last asked for other nodes, and whether an answer may come.
    asked: Option<Instant>,
}

impl Entry {
    fn is_proved(&self) -> bool {
        self.answered.is_some_and(|time| !is_past(time, PROOF_TIME))
    }
}

pub struct Discovery {
    network: Arc<Network>,
    socket: UdpSocket,
    random: Random,
    own: Place,
    own_id: Hash,
    record: Vec<u8>,
    record_number: u64,
    nodes: BTreeMap<PublicKey, Entry>,
    /// The nodes that the search starts from, which are never forgotten.
    first: Vec<Found>,
}

fn now() -> Duration {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(time) => time,
        Err(_) => Duration::ZERO,
    }
}

/// How many bits at the start of two hashes are the same.
fn common_bits(a: &Hash, b: &Hash) -> u32 {
    let mut bits = 0;
    for (a, b) in a.iter().zip(b) {
        let difference = a ^ b;
        bits += difference.leading_zeros();
        if difference != 0 {
            break;
        }
    }
    bits
}

fn distance(a: &Hash, b: &Hash) -> Hash {
    let mut out = *a;
    for (out, b) in out.iter_mut().zip(b) {
        *out ^= b;
    }
    out
}

/// Whether an address is only known in some network of its own.
fn is_private(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_private() || ip.is_link_local() || ip.is_loopback(),
        IpAddr::V6(ip) => ip.is_loopback() || (ip.octets()[0] & 0xfe) == 0xfc,
    }
}

/// Whether a node at `from` can know a node at `ip` that this one could reach too.
/// So nobody can make it send packets into its own network from outside.
fn is_plausible(ip: &IpAddr, from: &IpAddr) -> bool {
    !ip.is_unspecified() && !ip.is_multicast() && (!is_private(ip) || is_private(from))
}

/// The number and the time of the newest block.
fn place_of_head(node: &Node) -> (u64, u64) {
    let head = node.head_header();
    (head.number, head.timestamp)
}

impl Discovery {
    pub fn new(
        network: Arc<Network>,
        socket: UdpSocket,
        place: Place,
        first: Vec<Found>,
        seed: [u8; 32],
    ) -> Discovery {
        let own_id = keccak256(network.public());
        let mut out = Discovery {
            network,
            socket,
            random: Random::new(seed),
            own: place,
            own_id,
            record: Vec::new(),
            // After a restart it has to be higher than before.
            record_number: now().as_millis() as u64,
            nodes: BTreeMap::new(),
            first,
        };
        out.renew_record((0, 0));
        out
    }

    /// `head` has the number and the time of the newest block.
    fn renew_record(&mut self, head: (u64, u64)) {
        self.record_number += 1;
        let fork = self.network.fork_at(head.0, head.1);
        self.record = make_record(
            &self.network.key,
            &self.own,
            &fork,
            self.record_number,
            &mut self.random,
        );
    }

    fn send(&mut self, packet: &Packet, to: &Place) -> Hash {
        let expires = now().as_secs() + LIFETIME;
        let key = &self.network.key;
        let (hash, bytes) = packet.seal(key, &self.own, to, expires, &mut self.random);
        // It can get lost on its way too.
        let _ = self.socket.send_to(&bytes, SocketAddr::new(to.ip, to.udp));
        hash
    }

    /// Finds nodes for ever.
    pub fn run(mut self, shared: Arc<Shared>) {
        let _ = self
            .socket
            .set_read_timeout(Some(Duration::from_millis(100)));
        let mut last_search: Option<Instant> = None;
        let mut last_check: Option<Instant> = None;
        let mut last_record = Instant::now();
        let mut buffer = [0u8; MOST_PACKET + 1];
        let mut told = 0;
        loop {
            if let Ok((size, from)) = self.socket.recv_from(&mut buffer) {
                if size <= MOST_PACKET {
                    self.take(&shared, &buffer[..size], &from);
                }
            }
            if last_check.is_none_or(|time| is_past(time, ROUND_TIME)) {
                last_check = Some(Instant::now());
                self.check();
            }
            let count = self.network.contact_count();
            let pause = if count < ENOUGH {
                SEARCH_TIME
            } else {
                CALM_SEARCH_TIME
            };
            if last_search.is_none_or(|time| is_past(time, pause)) {
                last_search = Some(Instant::now());
                self.search();
            }
            // The fork in the record is that of the newest block.
            if is_past(last_record, RECORD_TIME) {
                last_record = Instant::now();
                let head = place_of_head(&shared.node());
                self.renew_record(head);
                if count >= told + 10 {
                    told = count;
                    let known = self.nodes.len();
                    tell(&[format!(
                        "knows {known} other nodes, and {count} of them have this chain"
                    )]);
                }
            }
        }
    }

    /// Pings new nodes and those that were silent for long, and forgets those that
    /// don't answer.
    fn check(&mut self) {
        for node in self.first.clone() {
            self.add(&node);
        }
        let mut pinged = Vec::new();
        let mut gone = Vec::new();
        for (key, entry) in self.nodes.iter_mut() {
            if let Some((_, time)) = entry.ping {
                if !is_past(time, ANSWER_TIME) {
                    continue;
                }
                entry.ping = None;
                entry.failures += 1;
                if entry.failures >= MOST_FAILURES {
                    gone.push(*key);
                    continue;
                }
            }
            if entry.answered.is_none_or(|time| is_past(time, CHECK_TIME)) && pinged.len() < 30 {
                pinged.push((*key, entry.place));
            }
        }
        for key in gone {
            self.nodes.remove(&key);
        }
        for (key, place) in pinged {
            self.ping(&key, &place);
        }
    }

    fn ping(&mut self, key: &PublicKey, place: &Place) {
        let hash = self.send(&Packet::Ping { tcp: self.own.tcp }, place);
        if let Some(entry) = self.nodes.get_mut(key) {
            entry.ping = Some((hash, Instant::now()));
        }
    }

    /// Takes a node into the table if there is room for it. Returns whether it is
    /// there.
    fn add(&mut self, node: &Found) -> bool {
        if self.nodes.contains_key(&node.key) {
            return true;
        }
        let id = keccak256(&node.key);
        if id == self.own_id || node.place.udp == 0 {
            return false;
        }
        let bits = common_bits(&id, &self.own_id);
        let (mut beside, mut tried) = (0, 0);
        for entry in self.nodes.values() {
            if entry.answered.is_none() {
                tried += 1;
            } else if common_bits(&entry.id, &self.own_id) == bits {
                beside += 1;
            }
        }
        if beside >= BUCKET_SIZE || tried >= MOST_TRIED {
            return false;
        }
        self.nodes.insert(
            node.key,
            Entry {
                place: node.place,
                id,
                answered: None,
                ping: None,
                failures: 0,
                request: None,
                has_record: false,
                asked: None,
            },
        );
        true
    }

    /// The nodes in the table that are nearest to an id, if they have answered.
    fn nearest(&self, id: &Hash, count: usize) -> Vec<Found> {
        let mut found = Vec::new();
        for (key, entry) in &self.nodes {
            if entry.is_proved() {
                let node = Found {
                    key: *key,
                    place: entry.place,
                };
                found.push((distance(&entry.id, id), node));
            }
        }
        found.sort_by_key(|(distance, _)| *distance);
        found.truncate(count);
        found.into_iter().map(|(_, node)| node).collect()
    }

    /// Asks some nodes for those near a random key.
    fn search(&mut self) {
        let mut target = [0u8; 64];
        target[..32].copy_from_slice(&self.random.take());
        target[32..].copy_from_slice(&self.random.take());
        // Other nodes have this one in their tables more if it looks for itself.
        if target[0] < 64 {
            target = *self.network.public();
        }
        for node in self.nearest(&keccak256(&target), ASKED_AT_ONCE) {
            self.send(&Packet::Find(target), &node.place);
            if let Some(entry) = self.nodes.get_mut(&node.key) {
                entry.asked = Some(Instant::now());
            }
        }
    }

    fn take(&mut self, shared: &Shared, bytes: &[u8], from: &SocketAddr) {
        let signed = match Signed::open(bytes) {
            Some(signed) => signed,
            None => return,
        };
        if signed.expires < now().as_secs() || signed.key == *self.network.public() {
            return;
        }
        let key = signed.key;
        let mut place = Place {
            ip: from.ip(),
            udp: from.port(),
            tcp: 0,
        };
        // Only a node that has answered a ping is really at its address. Others get
        // nothing that is longer than what they have sent.
        let is_proved = self
            .nodes
            .get(&key)
            .is_some_and(|entry| entry.is_proved() && entry.place.ip == place.ip);
        match signed.packet {
            Packet::Ping { tcp } => {
                let pong = Packet::Pong {
                    ping: signed.hash,
                    seen: None,
                };
                self.send(&pong, &place);
                place.tcp = tcp;
                if !is_proved && self.add(&Found { key, place }) {
                    let is_waiting = self.nodes.get(&key).is_some_and(|e| e.ping.is_some());
                    if !is_waiting {
                        self.ping(&key, &place);
                    }
                }
            }
            Packet::Pong { ping, seen } => self.take_pong(shared, &key, &ping, &place, seen),
            Packet::Find(target) => {
                if is_proved {
                    let nodes = self.nearest(&keccak256(&target), MOST_NODES);
                    for part in nodes.chunks(NODES_IN_PACKET) {
                        self.send(&Packet::Nodes(part.to_vec()), &place);
                    }
                }
            }
            Packet::Nodes(nodes) => {
                let was_asked = self
                    .nodes
                    .get(&key)
                    .and_then(|entry| entry.asked)
                    .is_some_and(|time| !is_past(time, 2 * ANSWER_TIME));
                if is_proved && was_asked {
                    for node in nodes.iter().take(MOST_NODES) {
                        if is_plausible(&node.place.ip, &place.ip) {
                            self.add(node);
                        }
                    }
                }
            }
            Packet::AskRecord => {
                if is_proved {
                    let answer = Packet::Record {
                        request: signed.hash,
                        record: self.record.clone(),
                    };
                    self.send(&answer, &place);
                }
            }
            Packet::Record { request, record } => {
                let entry = match self.nodes.get_mut(&key) {
                    Some(entry) if entry.request == Some(request) => entry,
                    _ => return,
                };
                entry.request = None;
                entry.has_record = true;
                if let Some((fork, port)) = read_record(&record, &key) {
                    if port != 0 && self.network.has_fork(&fork) {
                        let address = SocketAddr::new(entry.place.ip, port);
                        self.network.add_contact(Contact::new(key, address, false));
                    }
                }
            }
        }
    }

    fn take_pong(
        &mut self,
        shared: &Shared,
        key: &PublicKey,
        ping: &Hash,
        place: &Place,
        seen: Option<IpAddr>,
    ) {
        let entry = match self.nodes.get_mut(key) {
            Some(entry) if entry.ping.is_some_and(|(hash, _)| hash == *ping) => entry,
            _ => return,
        };
        entry.ping = None;
        entry.failures = 0;
        entry.answered = Some(Instant::now());
        entry.place.ip = place.ip;
        entry.place.udp = place.udp;
        let place = entry.place;
        let has_record = entry.has_record;
        // What others see is where this node is, unless it was told another address.
        if let Some(ip) = seen {
            if self.own.ip.is_unspecified() && !ip.is_unspecified() && !is_private(&ip) {
                self.own.ip = ip;
                let mut node = shared.node();
                let head = place_of_head(&node);
                node.enode = Some(self.network.enode(&SocketAddr::new(ip, self.own.tcp)));
                drop(node);
                self.renew_record(head);
            }
        }
        if !has_record {
            let hash = self.send(&Packet::AskRecord, &place);
            if let Some(entry) = self.nodes.get_mut(key) {
                entry.request = Some(hash);
            }
        }
    }
}
