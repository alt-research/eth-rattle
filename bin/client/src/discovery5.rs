// Finds other nodes, as Node Discovery v5.1 has it: a table of nodes by their
// distance to this one, whose nearest are asked for the records of more.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

use hashes::keccak256;
use p2p::discovery::{Found, Place};
use p2p::discovery5::{
    Id, Kind, Login, Message, Nonce, Packet, RECORDS_IN_PACKET, Session, challenge, log_in,
    opening, ordinary,
};
use p2p::{PublicKey, Random, Record};

use crate::Shared;
use crate::discovery::{
    ANSWER_TIME, ASKED_AT_ONCE, BUCKET_SIZE, CHECK_TIME, Common, LOWEST_PORT, MOST_FAILURES,
    MOST_NODES, MOST_TRIED, MOST_TRIED_CALLERS, common_bits, distance, is_past, is_plausible,
};
use crate::network::{MOST_BESIDE, is_near, net_of};

/// How long a challenge can be answered, in milliseconds.
const CHALLENGE_TIME: u64 = 2000;
/// How many challenges can wait for an answer. Anyone can cause one from any address, and
/// while there are so many, nobody else gets one.
const MOST_CHALLENGES: usize = 5000;
/// With how many nodes keys are kept.
const MOST_SESSIONS: usize = 1000;
/// How many nodes are pinged at once.
const PINGED_AT_ONCE: usize = 30;
/// Nodes at how many distances are asked for at once.
const DISTANCES: usize = 3;
/// The largest distance.
const FARTHEST: u64 = 256;

struct Entry {
    key: PublicKey,
    place: Place,
    /// There is none yet for nodes that were named by the user.
    record: Option<Record>,
    /// Its last answer.
    answered: Option<Instant>,
    failures: u32,
}

/// The keys shared with a node.
struct Keys {
    session: Session,
    /// How many messages were sent with them.
    count: u32,
    used: Instant,
}

/// A challenge that waits for an answer.
struct Asked {
    packet: Vec<u8>,
    head: Vec<u8>,
    /// The node's key, if it is known.
    key: Option<PublicKey>,
    time: Instant,
}

enum Question {
    Ping,
    /// Asks for nodes at these distances.
    Find(Vec<u64>),
}

/// A message that waits for an answer.
struct Request {
    name: [u8; 8],
    to: Id,
    key: PublicKey,
    address: SocketAddr,
    question: Question,
    message: Vec<u8>,
    /// That of the packet, which a challenge has too.
    nonce: Nonce,
    is_login: bool,
    time: Instant,
    /// How many packets and records have come for it.
    packets: u64,
    records: usize,
}

pub struct Table {
    own_id: Id,
    nodes: BTreeMap<Id, Entry>,
    sessions: BTreeMap<(Id, SocketAddr), Keys>,
    challenges: BTreeMap<(Id, SocketAddr), Asked>,
    requests: Vec<Request>,
    /// The nodes that the search starts from, which are never forgotten.
    first: Vec<Found>,
}

/// The distance of two nodes as the protocol counts it.
fn steps(a: &Id, b: &Id) -> u64 {
    FARTHEST - common_bits(a, b) as u64
}

impl Keys {
    /// A nonce that wasn't used with these keys.
    fn nonce(&mut self, random: &mut Random) -> Nonce {
        self.count = self.count.wrapping_add(1);
        let mut out = fresh_nonce(random);
        out[..4].copy_from_slice(&self.count.to_be_bytes());
        out
    }
}

fn fresh_nonce(random: &mut Random) -> Nonce {
    let mut out = [0u8; 12];
    out.copy_from_slice(&random.take()[..12]);
    out
}

impl Table {
    pub fn new(own: &PublicKey, first: Vec<Found>) -> Table {
        Table {
            own_id: keccak256(own),
            nodes: BTreeMap::new(),
            sessions: BTreeMap::new(),
            challenges: BTreeMap::new(),
            requests: Vec::new(),
            first,
        }
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Asks new nodes and those that were silent for long whether they are there,
    /// and forgets those that don't answer.
    pub fn check(&mut self, common: &mut Common) {
        for node in self.first.clone() {
            self.add(&node.key, &node.place, None, MOST_TRIED);
        }
        let mut at = 0;
        while at < self.requests.len() {
            if is_past(self.requests[at].time, ANSWER_TIME) {
                let request = self.requests.swap_remove(at);
                if request.packets == 0 {
                    self.fail(&request.to);
                }
            } else {
                at += 1;
            }
        }
        let mut old = Vec::new();
        for (place, asked) in &self.challenges {
            if is_past(asked.time, CHALLENGE_TIME) {
                old.push(*place);
            }
        }
        for place in old {
            self.challenges.remove(&place);
        }

        let mut silent = Vec::new();
        for (id, entry) in &self.nodes {
            let is_due = entry.answered.is_none_or(|time| is_past(time, CHECK_TIME));
            if is_due && !self.is_asked(id) && silent.len() < PINGED_AT_ONCE {
                silent.push(*id);
            }
        }
        for id in silent {
            self.ask(common, &id, Question::Ping);
        }
    }

    fn is_asked(&self, id: &Id) -> bool {
        self.requests.iter().any(|request| request.to == *id)
    }

    fn fail(&mut self, id: &Id) {
        if let Some(entry) = self.nodes.get_mut(id) {
            entry.failures += 1;
            if entry.failures >= MOST_FAILURES {
                self.nodes.remove(id);
            }
        }
    }

    /// Asks some nodes for those near a random place.
    pub fn search(&mut self, common: &mut Common) {
        let mut target = common.random.take();
        // Other nodes have this one in their tables more if it looks for itself.
        if target[0] < 64 {
            target = self.own_id;
        }
        let mut near = Vec::new();
        for (id, entry) in &self.nodes {
            if entry.answered.is_some() {
                near.push((distance(id, &target), *id));
            }
        }
        near.sort();
        near.truncate(ASKED_AT_ONCE);
        for (_, id) in near {
            let middle = steps(&id, &target);
            let mut wanted = vec![middle];
            let mut step = 1;
            while wanted.len() < DISTANCES {
                if middle + step <= FARTHEST {
                    wanted.push(middle + step);
                }
                if middle > step {
                    wanted.push(middle - step);
                }
                step += 1;
            }
            self.ask(common, &id, Question::Find(wanted));
        }
    }

    fn ask(&mut self, common: &mut Common, id: &Id, question: Question) {
        let (key, address) = match self.nodes.get(id) {
            Some(entry) => (entry.key, SocketAddr::new(entry.place.ip, entry.place.udp)),
            None => return,
        };
        let mut name = [0u8; 8];
        name.copy_from_slice(&common.random.take()[..8]);
        let message = match &question {
            Question::Ping => Message::Ping(common.record_number),
            Question::Find(distances) => Message::Find(distances.clone()),
        };
        let message = message.encode(&name);
        let is_asked = self.is_asked(id);
        let (nonce, packet) = match self.sessions.get_mut(&(*id, address)) {
            Some(keys) => {
                let nonce = keys.nonce(&mut common.random);
                let random = &mut common.random;
                let packet = ordinary(&self.own_id, id, &keys.session, &nonce, &message, random);
                (nonce, packet)
            }
            // The first has to get a challenge, and there is only one of those.
            None if is_asked => return,
            None => {
                let nonce = fresh_nonce(&mut common.random);
                let packet = opening(&self.own_id, id, &nonce, &mut common.random);
                (nonce, packet)
            }
        };
        common.send(&packet, &address);
        self.requests.push(Request {
            name,
            to: *id,
            key,
            address,
            question,
            message,
            nonce,
            is_login: false,
            time: Instant::now(),
            packets: 0,
            records: 0,
        });
    }

    /// Takes a packet. Returns whether it is one of this protocol.
    pub fn take(
        &mut self,
        common: &mut Common,
        shared: &Shared,
        bytes: &[u8],
        from: &SocketAddr,
    ) -> bool {
        let packet = match Packet::open(bytes, &self.own_id) {
            Some(packet) => packet,
            None => return false,
        };
        match &packet.kind {
            Kind::Challenge { number } => self.answer_challenge(common, &packet, *number, from),
            Kind::Ordinary(id) => {
                let mut text = None;
                if let Some(keys) = self.sessions.get_mut(&(*id, *from)) {
                    text = packet.read(&keys.session);
                    keys.used = Instant::now();
                }
                match text {
                    Some(text) => self.handle(common, shared, &text, id, from),
                    None => self.challenge(common, &packet.nonce, id, from),
                }
            }
            Kind::Login(login) => self.take_login(common, shared, &packet, login, from),
        }
        true
    }

    /// Sends the message again that a node couldn't read, with what it needs for that.
    fn answer_challenge(
        &mut self,
        common: &mut Common,
        packet: &Packet,
        number: u64,
        from: &SocketAddr,
    ) {
        let mut found = None;
        for (at, request) in self.requests.iter().enumerate() {
            if request.nonce == packet.nonce && request.address == *from && !request.is_login {
                found = Some(at);
            }
        }
        let at = match found {
            Some(at) => at,
            None => return,
        };
        let request = &self.requests[at];
        let record = if number >= common.record_number {
            &[][..]
        } else if number == 0
            && self.first.iter().any(|seed| {
                seed.key == request.key
                    && seed.place.tcp == 0
                    && SocketAddr::new(seed.place.ip, seed.place.udp) == *from
            })
        {
            common.boot_record.as_deref().unwrap_or(&common.record)
        } else {
            &common.record
        };
        let nonce = fresh_nonce(&mut common.random);
        let made = log_in(
            &common.network.key,
            &self.requests[at].key,
            &packet.head,
            record,
            &nonce,
            &self.requests[at].message,
            &mut common.random,
        );
        if let Some((bytes, session)) = made {
            let request = &mut self.requests[at];
            request.nonce = nonce;
            request.is_login = true;
            request.time = Instant::now();
            let id = request.to;
            self.keep(&id, from, session);
            common.send(&bytes, from);
        }
    }

    fn keep(&mut self, id: &Id, address: &SocketAddr, session: Session) {
        if self.sessions.len() >= MOST_SESSIONS {
            let mut oldest: Option<((Id, SocketAddr), Instant)> = None;
            for (place, keys) in &self.sessions {
                if oldest.is_none_or(|(_, used)| keys.used < used) {
                    oldest = Some((*place, keys.used));
                }
            }
            if let Some((place, _)) = oldest {
                self.sessions.remove(&place);
            }
        }
        let keys = Keys {
            session,
            count: 0,
            used: Instant::now(),
        };
        self.sessions.insert((*id, *address), keys);
    }

    /// Asks the sender of a packet that can't be read to prove who it is.
    fn challenge(&mut self, common: &mut Common, nonce: &Nonce, id: &Id, from: &SocketAddr) {
        let place = (*id, *from);
        if let Some(asked) = self.challenges.get(&place) {
            if !is_past(asked.time, CHALLENGE_TIME) {
                common.send(&asked.packet, from);
                return;
            }
        }
        if self.challenges.len() >= MOST_CHALLENGES {
            return;
        }
        let (mut number, mut key) = (0, None);
        if let Some(entry) = self.nodes.get(id) {
            key = Some(entry.key);
            if let Some(record) = &entry.record {
                number = record.number;
            }
        }
        let (packet, head) = challenge(id, nonce, number, &mut common.random);
        common.send(&packet, from);
        let asked = Asked {
            packet,
            head,
            key,
            time: Instant::now(),
        };
        self.challenges.insert(place, asked);
    }

    fn take_login(
        &mut self,
        common: &mut Common,
        shared: &Shared,
        packet: &Packet,
        login: &Login,
        from: &SocketAddr,
    ) {
        let asked = match self.challenges.remove(&(login.from, *from)) {
            Some(asked) if !is_past(asked.time, CHALLENGE_TIME) => asked,
            _ => return,
        };
        let record = login.record();
        let key = match &record {
            Some(record) => Some(record.key),
            None => asked.key,
        };
        let key = match key {
            Some(key) => key,
            None => return,
        };
        let own = &common.network.key;
        let session = match login.check(own, &key, &asked.head, &mut common.random) {
            Some(session) => session,
            None => return,
        };
        let text = match packet.read(&session) {
            Some(text) => text,
            None => return,
        };
        self.keep(&login.from, from, session);
        if let Some(record) = record {
            self.learn(common, record, &from.ip(), MOST_TRIED_CALLERS);
        }
        self.handle(common, shared, &text, &login.from, from);
    }

    /// Sends an answer, or nothing without keys for the node.
    fn answer(
        &mut self,
        common: &mut Common,
        id: &Id,
        to: &SocketAddr,
        name: &[u8],
        message: &Message,
    ) {
        if let Some(keys) = self.sessions.get_mut(&(*id, *to)) {
            let nonce = keys.nonce(&mut common.random);
            let text = message.encode(name);
            let random = &mut common.random;
            let packet = ordinary(&self.own_id, id, &keys.session, &nonce, &text, random);
            common.send(&packet, to);
        }
    }

    /// Takes a message. Its sender has proved who and where it is.
    fn handle(
        &mut self,
        common: &mut Common,
        shared: &Shared,
        text: &[u8],
        id: &Id,
        from: &SocketAddr,
    ) {
        let (message, name) = match Message::decode(text) {
            Ok(parts) => parts,
            Err(_) => return,
        };
        match message {
            Message::Ping(number) => {
                let pong = Message::Pong {
                    number: common.record_number,
                    seen: (from.ip(), from.port()),
                };
                self.answer(common, id, from, &name, &pong);
                self.want_record(common, id, number);
            }
            Message::Pong { number, seen } => {
                let found = self.requests.iter().position(|request| {
                    request.name[..] == name[..] && request.to == *id && request.address == *from
                });
                if let Some(at) = found {
                    if matches!(self.requests[at].question, Question::Ping) {
                        self.requests.swap_remove(at);
                        self.prove(common, id, from);
                        common.learn_place(shared, &from.ip(), &seen);
                        self.want_record(common, id, number);
                    }
                }
            }
            Message::Find(distances) => {
                let records = self.find(common, &distances, &from.ip());
                let total = records.len().div_ceil(RECORDS_IN_PACKET).max(1) as u64;
                if records.is_empty() {
                    self.answer(common, id, from, &name, &Message::Nodes { total, records });
                    return;
                }
                for part in records.chunks(RECORDS_IN_PACKET) {
                    let records = part.to_vec();
                    self.answer(common, id, from, &name, &Message::Nodes { total, records });
                }
            }
            Message::Nodes { total, records } => {
                self.take_nodes(common, id, from, &name, total, &records);
            }
            Message::Talk => self.answer(common, id, from, &name, &Message::TalkAnswer),
            Message::TalkAnswer => {}
        }
    }

    /// Asks a node for its record if the known one isn't the one with this number.
    fn want_record(&mut self, common: &mut Common, id: &Id, number: u64) {
        let is_old = match self.nodes.get(id) {
            Some(entry) => match &entry.record {
                Some(record) => record.number < number,
                None => true,
            },
            None => false,
        };
        // Whoever pings all the time doesn't get as many questions.
        if is_old && !self.is_asked(id) {
            self.ask(common, id, Question::Find(vec![0]));
        }
    }

    /// The records of nodes at some distances that have answered.
    fn find(&self, common: &Common, distances: &[u64], to: &IpAddr) -> Vec<Vec<u8>> {
        let mut is_wanted = [false; FARTHEST as usize + 1];
        for distance in distances {
            if *distance <= FARTHEST {
                is_wanted[*distance as usize] = true;
            }
        }
        let mut out = Vec::new();
        if is_wanted[0] {
            out.push(common.record.clone());
        }
        for (id, entry) in &self.nodes {
            let is_there = entry
                .answered
                .is_some_and(|time| !is_past(time, 2 * CHECK_TIME));
            if out.len() >= MOST_NODES {
                break;
            }
            if let Some(record) = &entry.record {
                let is_near = is_wanted[steps(id, &self.own_id) as usize];
                if is_there
                    && is_near
                    && record.place().is_some_and(|place| {
                        place.ip == entry.place.ip
                            && place.udp == entry.place.udp
                            && is_plausible(&place.ip, to)
                    })
                {
                    out.push(record.bytes.clone());
                }
            }
        }
        out
    }

    fn take_nodes(
        &mut self,
        common: &mut Common,
        id: &Id,
        from: &SocketAddr,
        name: &[u8],
        total: u64,
        records: &[Vec<u8>],
    ) {
        let found = self.requests.iter().position(|request| {
            request.name[..] == *name && request.to == *id && request.address == *from
        });
        let at = match found {
            Some(at) => at,
            None => return,
        };
        let distances = match &self.requests[at].question {
            Question::Find(distances) => distances.clone(),
            Question::Ping => return,
        };
        let request = &mut self.requests[at];
        let left = MOST_NODES.saturating_sub(request.records);
        request.records = request.records.saturating_add(records.len());
        request.packets += 1;
        if request.packets >= total || request.records >= MOST_NODES {
            self.requests.swap_remove(at);
        }
        self.prove(common, id, from);
        for bytes in records.iter().take(left) {
            if let Some(record) = Record::read(bytes) {
                if distances.contains(&steps(&keccak256(&record.key), id)) {
                    self.learn(common, record, &from.ip(), MOST_TRIED);
                }
            }
        }
    }

    /// A node has answered from this address, so it is where it should be, unless its record
    /// has another address by now.
    fn prove(&mut self, common: &Common, id: &Id, from: &SocketAddr) {
        let is_there =
            |entry: &&mut Entry| SocketAddr::new(entry.place.ip, entry.place.udp) == *from;
        if let Some(entry) = self.nodes.get_mut(id).filter(is_there) {
            entry.answered = Some(Instant::now());
            entry.failures = 0;
            if let Some(record) = &entry.record {
                common.add_contact(record, &entry.place.ip);
            }
        }
    }

    /// Takes a record that came from `from`. For `most_tried` see `add`.
    fn learn(&mut self, common: &Common, record: Record, from: &IpAddr, most_tried: usize) {
        let id = keccak256(&record.key);
        if record.ip.is_some_and(|ip| !is_plausible(&ip, from)) {
            return;
        }
        if self
            .nodes
            .get(&id)
            .and_then(|entry| entry.record.as_ref())
            .is_some_and(|known| record.number <= known.number)
        {
            return;
        }
        let place = record.place();
        // The table has room for few of the nodes of all networks, and those of this
        // one are rare. The record has their signature.
        if let (Some(place), true) = (&place, id != self.own_id) {
            common.add_contact(&record, &place.ip);
        }
        let place = place.filter(|place| place.udp > LOWEST_PORT);
        if let Some(entry) = self.nodes.get_mut(&id) {
            if let Some(place) = place {
                if (place.ip, place.udp) != (entry.place.ip, entry.place.udp) {
                    entry.answered = None;
                }
                entry.place = place;
            }
            entry.record = Some(record);
        } else if let Some(place) = place {
            let key = record.key;
            self.add(&key, &place, Some(record), most_tried);
        }
    }

    /// Takes a node into the table if there is room for it and fewer than `most_tried` haven't
    /// answered yet.
    fn add(&mut self, key: &PublicKey, place: &Place, record: Option<Record>, most_tried: usize) {
        let id = keccak256(key);
        if id == self.own_id || place.udp == 0 || self.nodes.contains_key(&id) {
            return;
        }
        let bits = common_bits(&id, &self.own_id);
        let (mut beside, mut tried, mut in_net) = (0, 0, 0);
        for (other, entry) in &self.nodes {
            in_net += (net_of(&entry.place.ip) == net_of(&place.ip)) as usize;
            if entry.answered.is_none() {
                tried += 1;
            } else if common_bits(other, &self.own_id) == bits {
                beside += 1;
            }
        }
        if in_net >= MOST_BESIDE && !is_near(&place.ip) {
            return;
        }
        if beside >= BUCKET_SIZE || tried >= most_tried {
            return;
        }
        self.nodes.insert(
            id,
            Entry {
                key: *key,
                place: *place,
                record,
                answered: None,
                failures: 0,
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whoever has one network can't fill the table.
    #[test]
    fn few_nodes_from_one_network() {
        let mut table = Table::new(&[0; 64], Vec::new());
        let mut number = 0;
        for (net, most) in [
            ("8.8.8.", MOST_BESIDE),
            ("8.8.9.", MOST_BESIDE),
            ("10.1.2.", 30),
        ] {
            let before = table.len();
            for i in 1..=30 {
                number += 1;
                let place = Place {
                    ip: format!("{net}{i}").parse().unwrap(),
                    udp: 30303,
                    tcp: 30303,
                };
                table.add(&[number; 64], &place, None, MOST_TRIED);
            }
            assert_eq!(table.len() - before, most, "{net}");
        }
    }
}
