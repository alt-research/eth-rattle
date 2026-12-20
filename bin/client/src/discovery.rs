// Finds other nodes, as Node Discovery v4 has it: a table of nodes by their distance
// to this one, whose nearest are asked for more. Those whose record says that they
// have the same chain are handed on, to be called. Version 5 runs beside it, at the
// same port.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hashes::keccak256;
use node::Node;
use p2p::discovery::{Found, MOST_PACKET, NODES_IN_PACKET, Packet, Place, Signed};
use p2p::eth::ForkId;
use p2p::{PublicKey, Random, Record, make_record, record_name};

use crate::discovery5::Table;
use crate::network::{MOST_BESIDE, Network, is_near, net_of};
use crate::{Shared, tell};

type Hash = [u8; 32];

/// How many nodes are kept for each distance.
pub const BUCKET_SIZE: usize = 16;
/// How many nodes an answer has.
pub const MOST_NODES: usize = 16;
/// How many nodes are asked for more at once.
pub const ASKED_AT_ONCE: usize = 3;
/// How long a packet counts, in seconds.
const LIFETIME: u64 = 20;
/// After so many missing answers in a row, a node is forgotten.
pub const MOST_FAILURES: u32 = 3;
/// How many nodes are tried that haven't answered yet.
pub const MOST_TRIED: usize = 500;
/// This many known nodes with the same chain are enough.
const ENOUGH: usize = 100;

// Times in milliseconds.

/// How long an answer may take.
pub const ANSWER_TIME: u64 = 1500;
/// For how long a node that has answered is known to be there.
const PROOF_TIME: u64 = 12 * 3_600_000;
/// How often each node in the table has to answer.
pub const CHECK_TIME: u64 = 300_000;
/// How often nodes are asked for more, at first and once there are enough.
const SEARCH_TIME: u64 = 500;
const CALM_SEARCH_TIME: u64 = 20_000;
/// How often silent nodes are looked for.
const ROUND_TIME: u64 = 500;
/// How often this node's record is made again.
const RECORD_TIME: u64 = 60_000;

/// Whether so many milliseconds have passed.
pub fn is_past(since: Instant, milliseconds: u64) -> bool {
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
    /// The number of the record that is known, if one is.
    record: Option<u64>,
    /// When it was last asked for other nodes, and whether an answer may come.
    asked: Option<Instant>,
}

impl Entry {
    fn is_proved(&self) -> bool {
        self.answered.is_some_and(|time| !is_past(time, PROOF_TIME))
    }
}

/// What both versions of the protocol need.
pub struct Common {
    pub network: Arc<Network>,
    pub random: Random,
    /// This node's newest record, and its number.
    pub record: Vec<u8>,
    pub record_number: u64,
    /// What the record says.
    recorded: Option<(ForkId, Place)>,
    own: Place,
    socket: UdpSocket,
}

pub struct Discovery {
    common: Common,
    own_id: Hash,
    newer: Table,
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
pub fn common_bits(a: &Hash, b: &Hash) -> u32 {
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

pub fn distance(a: &Hash, b: &Hash) -> Hash {
    let mut out = *a;
    for (out, b) in out.iter_mut().zip(b) {
        *out ^= b;
    }
    out
}

/// Whether a node at `from` can know a node at `ip` that this one could reach too.
/// So nobody can make it send packets into its own network from outside.
pub fn is_plausible(ip: &IpAddr, from: &IpAddr) -> bool {
    !ip.is_unspecified() && !ip.is_multicast() && (!is_near(ip) || is_near(from))
}

/// Takes a node into the table of the node with this id, if there is room for it. Returns
/// whether it is there.
fn add_node(nodes: &mut BTreeMap<PublicKey, Entry>, own_id: &Hash, node: &Found) -> bool {
    if nodes.contains_key(&node.key) {
        return true;
    }
    let id = keccak256(&node.key);
    if id == *own_id || node.place.udp == 0 {
        return false;
    }
    let bits = common_bits(&id, own_id);
    let (mut beside, mut tried, mut in_net) = (0, 0, 0);
    for entry in nodes.values() {
        in_net += (net_of(&entry.place.ip) == net_of(&node.place.ip)) as usize;
        if entry.answered.is_none() {
            tried += 1;
        } else if common_bits(&entry.id, own_id) == bits {
            beside += 1;
        }
    }
    if in_net >= MOST_BESIDE && !is_near(&node.place.ip) {
        return false;
    }
    if beside >= BUCKET_SIZE || tried >= MOST_TRIED {
        return false;
    }
    nodes.insert(
        node.key,
        Entry {
            place: node.place,
            id,
            answered: None,
            ping: None,
            failures: 0,
            request: None,
            record: None,
            asked: None,
        },
    );
    true
}

/// The number and the time of the newest block.
fn place_of_head(node: &Node) -> (u64, u64) {
    let head = node.head_header();
    (head.number, head.timestamp)
}

impl Common {
    /// Makes this node's record again if something in it has changed. `head` has the
    /// number and the time of the newest block.
    fn renew_record(&mut self, head: (u64, u64)) {
        let fork = self.network.fork_at(head.0, head.1);
        let content = Some((fork, self.own));
        if self.recorded == content {
            return;
        }
        self.recorded = content;
        self.record_number += 1;
        self.record = make_record(
            &self.network.key,
            &self.own,
            &fork,
            self.record_number,
            &mut self.random,
        );
    }

    pub fn send(&self, bytes: &[u8], to: &SocketAddr) {
        // It can get lost on its way too.
        let _ = self.socket.send_to(bytes, to);
    }

    /// What others see is where this node is, unless it was told another address. If
    /// they see another port, something on the way changes it for each of them, and
    /// new nodes couldn't reach this one there.
    pub fn learn_place(&mut self, shared: &Shared, seen: &(IpAddr, u16)) {
        let (ip, port) = *seen;
        if !self.own.ip.is_unspecified() || port != self.own.udp {
            return;
        }
        if !ip.is_unspecified() && !is_near(&ip) {
            self.own.ip = ip;
            let mut node = shared.node();
            let head = place_of_head(&node);
            node.enode = Some(self.network.enode(&SocketAddr::new(ip, self.own.tcp)));
            drop(node);
            self.renew_record(head);
            shared.node().record = Some(record_name(&self.record));
        }
    }

    /// Hands a node at `ip` on if it has the same chain.
    pub fn add_contact(&self, record: &Record, ip: &IpAddr) {
        self.network.add_record(record, ip);
    }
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
        let newer = Table::new(network.public(), first.clone());
        let mut common = Common {
            network,
            random: Random::new(seed),
            record: Vec::new(),
            // After a restart it has to be higher than before.
            record_number: now().as_millis() as u64,
            recorded: None,
            own: place,
            socket,
        };
        common.renew_record((0, 0));
        Discovery {
            common,
            own_id,
            newer,
            nodes: BTreeMap::new(),
            first,
        }
    }

    /// This node's newest record as a text.
    pub fn record_name(&self) -> String {
        record_name(&self.common.record)
    }

    fn send(&mut self, packet: &Packet, to: &Place) -> Hash {
        let expires = now().as_secs() + LIFETIME;
        let common = &mut self.common;
        let key = &common.network.key;
        let (hash, bytes) = packet.seal(key, &common.own, to, expires, &mut common.random);
        common.send(&bytes, &SocketAddr::new(to.ip, to.udp));
        hash
    }

    /// Finds nodes for ever.
    pub fn run(mut self, shared: Arc<Shared>) {
        let _ = self
            .common
            .socket
            .set_read_timeout(Some(Duration::from_millis(100)));
        let mut last_search: Option<Instant> = None;
        let mut last_check: Option<Instant> = None;
        let mut last_record = Instant::now();
        let mut buffer = [0u8; MOST_PACKET + 1];
        let mut told = 0;
        loop {
            if let Ok((size, from)) = self.common.socket.recv_from(&mut buffer) {
                if size <= MOST_PACKET {
                    let bytes = &buffer[..size];
                    if !self.newer.take(&mut self.common, &shared, bytes, &from) {
                        self.take(&shared, bytes, &from);
                    }
                }
            }
            if last_check.is_none_or(|time| is_past(time, ROUND_TIME)) {
                last_check = Some(Instant::now());
                self.check();
                self.newer.check(&mut self.common);
            }
            let count = self.common.network.contact_count();
            let pause = if count < ENOUGH {
                SEARCH_TIME
            } else {
                CALM_SEARCH_TIME
            };
            if last_search.is_none_or(|time| is_past(time, pause)) {
                last_search = Some(Instant::now());
                self.search();
                self.newer.search(&mut self.common);
            }
            // The fork in the record is that of the newest block.
            if is_past(last_record, RECORD_TIME) {
                last_record = Instant::now();
                let head = place_of_head(&shared.node());
                self.common.renew_record(head);
                shared.node().record = Some(self.record_name());
                if count >= told + 10 {
                    told = count;
                    // Some nodes are in both tables.
                    let known = self.nodes.len().max(self.newer.len());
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
        let ping = Packet::Ping {
            number: Some(self.common.record_number),
            tcp: self.common.own.tcp,
        };
        let hash = self.send(&ping, place);
        if let Some(entry) = self.nodes.get_mut(key) {
            entry.ping = Some((hash, Instant::now()));
        }
    }

    /// Takes a node into the table if there is room for it. Returns whether it is
    /// there.
    fn add(&mut self, node: &Found) -> bool {
        add_node(&mut self.nodes, &self.own_id, node)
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
        target[..32].copy_from_slice(&self.common.random.take());
        target[32..].copy_from_slice(&self.common.random.take());
        // Other nodes have this one in their tables more if it looks for itself.
        if target[0] < 64 {
            target = *self.common.network.public();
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
        if signed.expires < now().as_secs() || signed.key == *self.common.network.public() {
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
            Packet::Ping { tcp, .. } => {
                let pong = Packet::Pong {
                    number: Some(self.common.record_number),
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
            Packet::Pong { ping, seen, number } => {
                self.take_pong(shared, &key, &ping, &place, seen, number)
            }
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
                        record: self.common.record.clone(),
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
                let ip = entry.place.ip;
                if let Some(record) = Record::read(&record) {
                    if record.key == key {
                        entry.record = Some(record.number);
                        self.common.add_contact(&record, &ip);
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
        seen: Option<(IpAddr, u16)>,
        number: Option<u64>,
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
        // A node without a number has no record, and one with a higher number a new one.
        let is_new = match (number, entry.record) {
            (Some(number), Some(known)) => number > known,
            (number, _) => number.is_some(),
        };
        if let Some(seen) = seen {
            self.common.learn_place(shared, &seen);
        }
        if is_new {
            let hash = self.send(&Packet::AskRecord, &place);
            if let Some(entry) = self.nodes.get_mut(key) {
                entry.request = Some(hash);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whoever has one network can't fill the table.
    #[test]
    fn few_nodes_from_one_network() {
        let mut nodes = BTreeMap::new();
        let mut number = 0;
        for (net, most) in [
            ("8.8.8.", MOST_BESIDE),
            ("8.8.9.", MOST_BESIDE),
            ("10.1.2.", 30),
        ] {
            let mut count = 0;
            for i in 1..=30 {
                number += 1;
                let place = Place {
                    ip: format!("{net}{i}").parse().unwrap(),
                    udp: 30303,
                    tcp: 30303,
                };
                let key = [number; 64];
                count += add_node(&mut nodes, &[0; 32], &Found { key, place }) as usize;
            }
            assert_eq!(count, most, "{net}");
        }
    }
}
