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
use crate::network::{MOST_BESIDE, Network, is_near, is_special, net_of};
use crate::{Shared, tell};

type Hash = [u8; 32];

/// How many nodes are kept for each distance.
pub const BUCKET_SIZE: usize = 16;
/// How many nodes an answer has.
pub const MOST_NODES: usize = 16;
/// How many nodes are asked for more at once.
pub const ASKED_AT_ONCE: usize = 3;
/// Leave time for the other node to ping us and receive our pong, as in geth.
const BOND_TIME: u64 = 500;
/// How long a packet counts, in seconds.
const LIFETIME: u64 = 20;
/// After so many missing answers in a row, a node is forgotten.
pub const MOST_FAILURES: u32 = 3;
/// How many nodes are tried that haven't answered yet, and with how many of them one is still
/// taken that has only called. Anyone can make up any number of those.
pub const MOST_TRIED: usize = 500;
pub const MOST_TRIED_CALLERS: usize = 250;
/// Nodes that others tell of have higher ports than this, as in geth. At the lower ones are
/// services that aren't meant.
pub const LOWEST_PORT: u16 = 1024;
/// Where this node is: how many others have to say the same, which more than half of the last
/// ones do, and how many of those count.
const LEAST_VOTES: usize = 3;
const MOST_VOTES: usize = 20;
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
    /// The ping that waits for an answer, and where it went.
    ping: Option<(Hash, Instant, IpAddr)>,
    failures: u32,
    /// The request for its record.
    request: Option<Hash>,
    /// When to ask for its record, or to try once more if the packets crossed.
    ask_record_at: Option<Instant>,
    /// The number of the record that is known, if one is.
    record: Option<u64>,
    /// When it was last asked for other nodes, and how many it may still name.
    asked: Option<Instant>,
    left: usize,
}

impl Entry {
    fn is_proved(&self) -> bool {
        self.answered.is_some_and(|time| !is_past(time, PROOF_TIME))
    }
}

/// What other nodes say about where this one is. Each network has one vote, the last one.
#[derive(Default)]
struct Votes {
    list: Vec<([u8; 8], IpAddr)>,
}

impl Votes {
    /// Takes the vote of a node at `from`. Returns the address if there are enough for it.
    fn add(&mut self, from: &IpAddr, seen: &IpAddr) -> Option<IpAddr> {
        let net = net_of(from);
        let seen = seen.to_canonical();
        self.list.retain(|(other, _)| *other != net);
        if self.list.len() >= MOST_VOTES {
            self.list.remove(0);
        }
        self.list.push((net, seen));
        let same = self.list.iter().filter(|(_, ip)| *ip == seen).count();
        (same >= LEAST_VOTES && 2 * same > self.list.len()).then_some(seen)
    }
}

/// What both versions of the protocol need.
pub struct Common {
    pub network: Arc<Network>,
    pub random: Random,
    /// This node's newest record, and its number.
    pub record: Vec<u8>,
    pub record_number: u64,
    /// An earlier record for the first handshake with a discovery-only seed.
    pub boot_record: Option<Vec<u8>>,
    /// What the record says.
    recorded: Option<(ForkId, Place)>,
    own: Place,
    /// Whether the user has said where this node is.
    is_told: bool,
    votes: Votes,
    socket: UdpSocket,
    /// Whether it is one for both kinds of addresses, where those of IPv4 have a longer form.
    is_for_both: bool,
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
    !is_special(ip)
        && (!ip.to_canonical().is_loopback() || from.to_canonical().is_loopback())
        && (!is_near(ip) || is_near(from))
}

/// Takes a node into the table of the node with this id, if there is room for it and fewer
/// than `most_tried` haven't answered yet. Returns whether it is there.
fn add_node(
    nodes: &mut BTreeMap<PublicKey, Entry>,
    own_id: &Hash,
    node: &Found,
    most_tried: usize,
) -> bool {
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
    if beside >= BUCKET_SIZE || tried >= most_tried {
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
            ask_record_at: None,
            record: None,
            asked: None,
            left: 0,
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
        // Bootnodoor needs a UDP endpoint in a first handshake. Give that record
        // its own, lower sequence so the ordinary record always supersedes it.
        self.boot_record = if self.own.ip.is_unspecified() {
            let bytes = p2p::make_boot_record(
                &self.network.key,
                &self.own,
                &fork,
                self.record_number,
                &mut self.random,
            );
            self.record_number += 1;
            Some(bytes)
        } else {
            None
        };
        self.record = make_record(
            &self.network.key,
            &self.own,
            &fork,
            self.record_number,
            &mut self.random,
        );
    }

    pub fn send(&self, bytes: &[u8], to: &SocketAddr) {
        let ip = match to.ip().to_canonical() {
            IpAddr::V4(ip) if self.is_for_both => IpAddr::V6(ip.to_ipv6_mapped()),
            ip => ip,
        };
        // It can get lost on its way too.
        let _ = self.socket.send_to(bytes, SocketAddr::new(ip, to.port()));
    }

    /// What enough others see is where this node is, unless it was told another address. If
    /// they see another port, something on the way changes it for each of them, and
    /// new nodes couldn't reach this one there.
    pub fn learn_place(&mut self, shared: &Shared, from: &IpAddr, seen: &(IpAddr, u16)) {
        let (ip, port) = *seen;
        if self.is_told || port != self.own.udp || is_special(&ip) || is_near(&ip) {
            return;
        }
        if let Some(ip) = self.votes.add(from, &ip) {
            if ip == self.own.ip {
                return;
            }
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
        mut first: Vec<Found>,
        seed: [u8; 32],
    ) -> Discovery {
        // Received packets use the short form, including replies to mapped IPv4 seeds.
        for node in &mut first {
            node.place.ip = node.place.ip.to_canonical();
        }
        let own_id = keccak256(network.public());
        let newer = Table::new(network.public(), first.clone());
        let is_for_both = socket.local_addr().is_ok_and(|own| own.is_ipv6());
        let mut common = Common {
            network,
            random: Random::new(seed),
            record: Vec::new(),
            boot_record: None,
            // After a restart it has to be higher than before.
            record_number: now().as_millis() as u64,
            recorded: None,
            own: place,
            is_told: !place.ip.is_unspecified(),
            votes: Votes::default(),
            socket,
            is_for_both,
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
                // Records say the short form.
                let from = SocketAddr::new(from.ip().to_canonical(), from.port());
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
            self.add(&node, MOST_TRIED);
        }
        let mut pinged = Vec::new();
        let mut gone = Vec::new();
        let mut records = Vec::new();
        let now = Instant::now();
        for (key, entry) in self.nodes.iter_mut() {
            if entry.ask_record_at.is_some_and(|at| now >= at) && records.len() < 30 {
                entry.ask_record_at = None;
                if entry.is_proved() {
                    records.push((*key, entry.place));
                }
            }
            if let Some((_, time, _)) = entry.ping {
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
        for (key, place) in records {
            let hash = self.send(&Packet::AskRecord, &place);
            if let Some(entry) = self.nodes.get_mut(&key) {
                if entry.request.is_none() {
                    entry.ask_record_at = Some(Instant::now() + Duration::from_millis(ANSWER_TIME));
                }
                entry.request = Some(hash);
            }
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
            entry.ping = Some((hash, Instant::now(), place.ip));
        }
    }

    /// Takes a node into the table if there is room for it. Returns whether it is
    /// there.
    fn add(&mut self, node: &Found, most_tried: usize) -> bool {
        add_node(&mut self.nodes, &self.own_id, node, most_tried)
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
            if self
                .nodes
                .get(&node.key)
                .and_then(|entry| entry.answered)
                .is_none_or(|time| !is_past(time, BOND_TIME))
            {
                continue;
            }
            self.send(&Packet::Find(target), &node.place);
            if let Some(entry) = self.nodes.get_mut(&node.key) {
                entry.asked = Some(Instant::now());
                entry.left = MOST_NODES;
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
        let known = self.nodes.get(&key).filter(|entry| entry.is_proved());
        let is_known = known.is_some();
        let is_proved = known.is_some_and(|entry| entry.place.ip == place.ip);
        match signed.packet {
            Packet::Ping { tcp, .. } => {
                let pong = Packet::Pong {
                    number: Some(self.common.record_number),
                    ping: signed.hash,
                    seen: None,
                };
                self.send(&pong, &place);
                place.tcp = tcp;
                // One that is known somewhere else stays there for as long as it answers.
                // Others may have sent the packet again from here.
                if !is_known && self.add(&Found { key, place }, MOST_TRIED_CALLERS) {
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
                    let mut nodes = self.nearest(&keccak256(&target), MOST_NODES);
                    nodes.retain(|node| is_plausible(&node.place.ip, &place.ip));
                    for part in nodes.chunks(NODES_IN_PACKET) {
                        self.send(&Packet::Nodes(part.to_vec()), &place);
                    }
                }
            }
            Packet::Nodes(nodes) => {
                let entry = match self.nodes.get_mut(&key) {
                    Some(entry) if is_proved => entry,
                    _ => return,
                };
                if entry
                    .asked
                    .is_none_or(|time| is_past(time, 2 * ANSWER_TIME))
                {
                    return;
                }
                // They come in several packets, but not in any number of them.
                let count = std::cmp::min(nodes.len(), entry.left);
                entry.left -= count;
                for node in &nodes[..count] {
                    let Place { ip, udp, .. } = node.place;
                    if is_plausible(&ip, &place.ip) && udp > LOWEST_PORT {
                        self.add(node, MOST_TRIED);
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
                    Some(entry) if entry.request == Some(request) && entry.place.ip == place.ip => {
                        entry
                    }
                    _ => return,
                };
                let ip = entry.place.ip;
                if let Some(record) = Record::read(&record) {
                    if record.key == key {
                        entry.request = None;
                        entry.ask_record_at = None;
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
        // Whoever got the ping could send the answer in the name of any other address, which
        // would then get what this node sends. So it has to come from where the ping went.
        let is_answer = |sent: (Hash, Instant, IpAddr)| {
            sent.0 == *ping && sent.2.to_canonical() == place.ip.to_canonical()
        };
        let entry = match self.nodes.get_mut(key) {
            Some(entry) if entry.ping.is_some_and(is_answer) => entry,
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
            self.common.learn_place(shared, &place.ip, &seen);
        }
        if is_new {
            entry.request = None;
            entry.ask_record_at = Some(Instant::now() + Duration::from_millis(BOND_TIME));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_loopback_can_relay_loopback() {
        for (local, lan) in [
            ("127.0.0.1", "10.1.2.3"),
            ("::1", "fd00::24"),
            ("::ffff:127.0.0.1", "192.168.1.5"),
        ] {
            let local = local.parse().unwrap();
            let lan = lan.parse().unwrap();
            assert!(!is_plausible(&local, &lan));
            assert!(is_plausible(&local, &local));
            assert!(is_plausible(&lan, &lan));
            assert!(!is_plausible(&lan, &"8.8.4.4".parse().unwrap()));
        }
    }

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
                let node = Found { key, place };
                count += add_node(&mut nodes, &[0; 32], &node, MOST_TRIED) as usize;
            }
            assert_eq!(count, most, "{net}");
        }
    }

    /// Nodes that only say that they are there leave room for those that others know.
    #[test]
    fn callers_leave_room() {
        let mut nodes = BTreeMap::new();
        let mut counts = [0; 2];
        for (i, most) in [MOST_TRIED_CALLERS, MOST_TRIED].into_iter().enumerate() {
            for number in 0..1000u32 {
                let mut key = [i as u8; 64];
                key[..4].copy_from_slice(&number.to_be_bytes());
                let place = Place {
                    ip: "10.0.0.1".parse().unwrap(),
                    udp: 30303,
                    tcp: 30303,
                };
                counts[i] += add_node(&mut nodes, &[0; 32], &Found { key, place }, most) as usize;
            }
        }
        assert_eq!(
            counts,
            [MOST_TRIED_CALLERS, MOST_TRIED - MOST_TRIED_CALLERS]
        );
    }

    #[test]
    fn mapped_votes_count_for_the_same_address() {
        let ip = |text: &str| -> IpAddr { text.parse().unwrap() };
        let own = ip("8.8.8.8");
        let mapped = ip("::ffff:8.8.8.8");
        let mut votes = Votes::default();
        assert_eq!(votes.add(&ip("20.0.1.1"), &own), None);
        assert_eq!(votes.add(&ip("::ffff:20.0.1.2"), &mapped), None);
        assert_eq!(votes.add(&ip("20.0.2.1"), &own), None);
        assert_eq!(votes.add(&ip("20.0.3.1"), &mapped), Some(own));
        assert_eq!(votes.add(&ip("20.0.2.1"), &mapped), Some(own));
    }

    /// One node, or many in the same network, can't say alone where this one is.
    #[test]
    fn the_place_needs_votes() {
        let ip = |text: &str| -> IpAddr { text.parse().unwrap() };
        let (own, wrong) = (ip("8.8.8.8"), ip("9.9.9.9"));
        let mut votes = Votes::default();
        for i in 0..100 {
            assert_eq!(votes.add(&ip(&format!("20.0.0.{i}")), &wrong), None);
        }
        assert_eq!(votes.add(&ip("20.0.1.1"), &own), None);
        assert_eq!(votes.add(&ip("20.0.2.1"), &own), None);
        assert_eq!(votes.add(&ip("20.0.3.1"), &own), Some(own));
        assert_eq!(votes.add(&ip("20.0.4.1"), &wrong), None);
        assert_eq!(votes.add(&ip("20.0.5.1"), &wrong), None);
        // The address can change.
        let mut found = None;
        for i in 0..MOST_VOTES {
            found = found.or(votes.add(&ip(&format!("30.0.{i}.1")), &wrong));
        }
        assert_eq!(found, Some(wrong));
        assert_eq!(votes.list.len(), MOST_VOTES);
    }
}
