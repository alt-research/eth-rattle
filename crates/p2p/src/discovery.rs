// How nodes find each other: the packets of Node Discovery v4, and node records as
// of EIP-778 with the forks of their chain as of EIP-2124.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use curves::{expand, recover};
use hashes::keccak256;
use rlp::{Reader, RlpError, put_bytes, put_list, put_u64};

use crate::eth::ForkId;
use crate::random::Random;
use crate::rlpx::{Key, PublicKey};

type Hash = [u8; 32];

/// The largest packet.
pub const MOST_PACKET: usize = 1280;
/// How many nodes fit in one packet.
pub const NODES_IN_PACKET: usize = 12;
const HEAD_SIZE: usize = 32 + 65 + 1;
const MOST_RECORD: usize = 300;

const PING: u8 = 1;
const PONG: u8 = 2;
const FIND: u8 = 3;
const NODES: u8 = 4;
const ASK_RECORD: u8 = 5;
const RECORD: u8 = 6;

/// Where a node is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Place {
    pub ip: IpAddr,
    pub udp: u16,
    pub tcp: u16,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Found {
    pub key: PublicKey,
    pub place: Place,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Packet {
    /// Asks whether the receiver is there. It has the sender's port for connections.
    Ping {
        tcp: u16,
    },
    /// The answer, with the hash of the ping and the address that it came from.
    Pong {
        ping: Hash,
        seen: Option<IpAddr>,
    },
    /// Asks for the nodes closest to a key.
    Find(PublicKey),
    Nodes(Vec<Found>),
    /// Asks for the node's record.
    AskRecord,
    /// The answer, with the hash of the question.
    Record {
        request: Hash,
        record: Vec<u8>,
    },
}

/// A packet with the key that has signed it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Signed {
    pub hash: Hash,
    pub key: PublicKey,
    pub packet: Packet,
    /// The time from which on it doesn't count, in seconds. The answer with a
    /// record has none.
    pub expires: u64,
}

fn put_ip(out: &mut Vec<u8>, ip: &IpAddr) {
    match ip {
        IpAddr::V4(ip) => put_bytes(out, &ip.octets()),
        IpAddr::V6(ip) => put_bytes(out, &ip.octets()),
    }
}

/// Some nodes leave their own address empty.
fn read_ip(reader: &mut Reader) -> Result<Option<IpAddr>, RlpError> {
    let bytes = reader.bytes()?;
    if bytes.len() == 4 {
        let mut ip = [0u8; 4];
        ip.copy_from_slice(bytes);
        Ok(Some(IpAddr::V4(Ipv4Addr::from(ip))))
    } else if bytes.len() == 16 {
        let mut ip = [0u8; 16];
        ip.copy_from_slice(bytes);
        Ok(Some(IpAddr::V6(Ipv6Addr::from(ip))))
    } else {
        Ok(None)
    }
}

fn read_port(reader: &mut Reader) -> Result<u16, RlpError> {
    let port = reader.u64()?;
    if port > 0xffff {
        Err(RlpError::WrongLength)
    } else {
        Ok(port as u16)
    }
}

fn read_key(reader: &mut Reader) -> Result<PublicKey, RlpError> {
    let bytes = reader.bytes()?;
    if bytes.len() != 64 {
        return Err(RlpError::WrongLength);
    }
    let mut key = [0u8; 64];
    key.copy_from_slice(bytes);
    Ok(key)
}

fn put_place(out: &mut Vec<u8>, place: &Place) {
    put_ip(out, &place.ip);
    put_u64(out, place.udp as u64);
    put_u64(out, place.tcp as u64);
}

impl Packet {
    /// Makes a packet for the node at `to`, and its hash. `own` is where this node
    /// is.
    pub fn seal(
        &self,
        key: &Key,
        own: &Place,
        to: &Place,
        expires: u64,
        random: &mut Random,
    ) -> (Hash, Vec<u8>) {
        let mut fields = Vec::new();
        let mut part = Vec::new();
        let kind = match self {
            Packet::Ping { .. } => {
                put_u64(&mut fields, 4);
                put_place(&mut part, own);
                put_list(&mut fields, &part);
                part.clear();
                put_place(&mut part, &Place { tcp: 0, ..*to });
                put_list(&mut fields, &part);
                PING
            }
            Packet::Pong { ping, .. } => {
                put_place(&mut part, &Place { tcp: 0, ..*to });
                put_list(&mut fields, &part);
                put_bytes(&mut fields, ping);
                PONG
            }
            Packet::Find(target) => {
                put_bytes(&mut fields, target);
                FIND
            }
            Packet::Nodes(nodes) => {
                for node in nodes {
                    let mut item = Vec::new();
                    put_place(&mut item, &node.place);
                    put_bytes(&mut item, &node.key);
                    put_list(&mut part, &item);
                }
                put_list(&mut fields, &part);
                NODES
            }
            Packet::AskRecord => ASK_RECORD,
            Packet::Record { request, record } => {
                put_bytes(&mut fields, request);
                fields.extend_from_slice(record);
                RECORD
            }
        };
        if kind != RECORD {
            put_u64(&mut fields, expires);
        }
        let mut data = vec![kind];
        put_list(&mut data, &fields);
        let made = key.sign(&keccak256(&data), random);
        let mut rest = made.r.to_vec();
        rest.extend_from_slice(&made.s);
        rest.push(made.odd as u8);
        rest.extend_from_slice(&data);
        let hash = keccak256(&rest);
        let mut out = hash.to_vec();
        out.extend_from_slice(&rest);
        (hash, out)
    }
}

impl Signed {
    /// Reads a packet, and finds out who has signed it.
    pub fn open(bytes: &[u8]) -> Option<Signed> {
        if bytes.len() <= HEAD_SIZE || bytes.len() > MOST_PACKET {
            return None;
        }
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&bytes[..32]);
        if keccak256(&bytes[32..]) != hash || bytes[96] > 1 {
            return None;
        }
        let mut r = [0u8; 32];
        r.copy_from_slice(&bytes[32..64]);
        let mut s = [0u8; 32];
        s.copy_from_slice(&bytes[64..96]);
        let key = recover(&keccak256(&bytes[97..]), &r, &s, bytes[96] == 1)?;
        let (packet, expires) = read_packet(bytes[97], &bytes[HEAD_SIZE..]).ok()?;
        Some(Signed {
            hash,
            key,
            packet,
            expires,
        })
    }
}

/// More fields than these can come, and more bytes after them.
fn read_packet(kind: u8, data: &[u8]) -> Result<(Packet, u64), RlpError> {
    let mut reader = Reader::new(data).list()?;
    let packet = match kind {
        PING => {
            reader.u64()?;
            let mut from = reader.list()?;
            read_ip(&mut from)?;
            read_port(&mut from)?;
            let tcp = read_port(&mut from)?;
            reader.list()?;
            Packet::Ping { tcp }
        }
        PONG => {
            let seen = read_ip(&mut reader.list()?)?;
            let ping = reader.hash()?;
            Packet::Pong { ping, seen }
        }
        FIND => Packet::Find(read_key(&mut reader)?),
        NODES => {
            let mut items = reader.list()?;
            let mut nodes = Vec::new();
            while !items.is_empty() {
                let mut item = items.list()?;
                let ip = read_ip(&mut item)?;
                let udp = read_port(&mut item)?;
                let tcp = read_port(&mut item)?;
                let key = read_key(&mut item)?;
                if let Some(ip) = ip {
                    let place = Place { ip, udp, tcp };
                    nodes.push(Found { key, place });
                }
            }
            Packet::Nodes(nodes)
        }
        ASK_RECORD => Packet::AskRecord,
        RECORD => {
            let request = reader.hash()?;
            let record = reader.raw()?.to_vec();
            return Ok((Packet::Record { request, record }, u64::MAX));
        }
        _ => return Err(RlpError::WrongLength),
    };
    Ok((packet, reader.u64()?))
}

// Node records.

/// Makes this node's record. The newest has the highest `number`.
pub fn make_record(
    key: &Key,
    place: &Place,
    fork: &ForkId,
    number: u64,
    random: &mut Random,
) -> Vec<u8> {
    let mut content = Vec::new();
    put_u64(&mut content, number);
    put_bytes(&mut content, b"eth");
    let mut id = Vec::new();
    put_bytes(&mut id, &fork.sum);
    put_u64(&mut id, fork.next);
    let mut entry = Vec::new();
    put_list(&mut entry, &id);
    put_list(&mut content, &entry);
    put_bytes(&mut content, b"id");
    put_bytes(&mut content, b"v4");
    // The names have to be in order.
    let names: [&[u8]; 3] = match place.ip {
        IpAddr::V4(_) => [b"ip", b"tcp", b"udp"],
        IpAddr::V6(_) => [b"ip6", b"tcp6", b"udp6"],
    };
    put_bytes(&mut content, names[0]);
    put_ip(&mut content, &place.ip);
    put_bytes(&mut content, b"secp256k1");
    let mut short = [0u8; 33];
    short[0] = 2 + (key.public[63] & 1);
    short[1..].copy_from_slice(&key.public[..32]);
    put_bytes(&mut content, &short);
    put_bytes(&mut content, names[1]);
    put_u64(&mut content, place.tcp as u64);
    put_bytes(&mut content, names[2]);
    put_u64(&mut content, place.udp as u64);

    let mut signed = Vec::new();
    put_list(&mut signed, &content);
    let made = key.sign(&keccak256(&signed), random);
    let mut signature = made.r.to_vec();
    signature.extend_from_slice(&made.s);
    let mut fields = Vec::new();
    put_bytes(&mut fields, &signature);
    fields.extend_from_slice(&content);
    let mut out = Vec::new();
    put_list(&mut out, &fields);
    out
}

/// The fork of a node's chain and its port for connections, from its record, if
/// `key` has signed that. Nodes without a chain, such as consensus clients, have no
/// fork.
pub fn read_record(record: &[u8], key: &PublicKey) -> Option<(ForkId, u16)> {
    if record.len() > MOST_RECORD {
        return None;
    }
    let mut reader = Reader::of_list(record).ok()?;
    let signature = reader.bytes().ok()?;
    if signature.len() != 64 {
        return None;
    }
    let content = reader.rest();
    reader.u64().ok()?;
    let (mut fork, mut port, mut is_own) = (None, None, false);
    while !reader.is_empty() {
        let name = reader.bytes().ok()?;
        if name == b"eth" {
            let mut id = reader.list().ok()?.list().ok()?;
            let sum = id.bytes().ok()?;
            if sum.len() != 4 {
                return None;
            }
            let mut fixed = [0u8; 4];
            fixed.copy_from_slice(sum);
            let next = id.u64().ok()?;
            fork = Some(ForkId { sum: fixed, next });
        } else if name == b"secp256k1" {
            let bytes = reader.bytes().ok()?;
            if bytes.len() != 33 {
                return None;
            }
            let mut short = [0u8; 33];
            short.copy_from_slice(bytes);
            is_own = expand(&short)? == *key;
        } else if name == b"tcp" {
            port = Some(read_port(&mut reader).ok()?);
        } else {
            reader.raw().ok()?;
        }
    }
    let (fork, port) = (fork?, port?);
    let mut signed = Vec::new();
    put_list(&mut signed, content);
    let hash = keccak256(&signed);
    let mut r = [0u8; 32];
    r.copy_from_slice(&signature[..32]);
    let mut s = [0u8; 32];
    s.copy_from_slice(&signature[32..]);
    // A record doesn't say which of the two keys has signed it.
    let is_signed = [false, true]
        .iter()
        .any(|odd| recover(&hash, &r, &s, *odd) == Some(*key));
    if is_own && is_signed {
        Some((fork, port))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn packets_come_back() {
        let mut random = Random::new([3; 32]);
        let key = Key::fresh(&mut random);
        let place = |last, udp| Place {
            ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, last)),
            udp,
            tcp: 30303,
        };
        let (own, to) = (place(1, 30303), place(2, 30304));
        let six = Place {
            ip: IpAddr::V6(Ipv6Addr::from([7; 16])),
            ..own
        };
        let nodes = vec![
            Found {
                key: [9; 64],
                place: six,
            };
            NODES_IN_PACKET
        ];
        for packet in [
            Packet::Ping { tcp: 30303 },
            Packet::Pong {
                ping: [5; 32],
                seen: Some(to.ip),
            },
            Packet::Find([8; 64]),
            Packet::Nodes(nodes),
            Packet::AskRecord,
        ] {
            let (hash, mut sealed) = packet.seal(&key, &own, &to, 77, &mut random);
            assert!(sealed.len() <= MOST_PACKET);
            let opened = Signed::open(&sealed).unwrap();
            assert_eq!(opened.hash, hash);
            assert_eq!(opened.key, key.public);
            assert_eq!(opened.expires, 77);
            assert_eq!(opened.packet, packet);
            let last = sealed.len() - 1;
            sealed[last] ^= 1;
            assert_eq!(Signed::open(&sealed), None);
        }
    }

    #[test]
    fn records_come_back() {
        let mut random = Random::new([4; 32]);
        let key = Key::fresh(&mut random);
        let place = Place {
            ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            udp: 1,
            tcp: 2,
        };
        let fork = ForkId {
            sum: [0, 1, 2, 3],
            next: 9,
        };
        let record = make_record(&key, &place, &fork, 5, &mut random);
        assert_eq!(read_record(&record, &key.public), Some((fork, 2)));
        assert_eq!(read_record(&record, &[1; 64]), None);
        for at in 0..record.len() {
            let mut changed = record.clone();
            changed[at] ^= 1;
            assert_eq!(read_record(&changed, &key.public), None, "byte {at}");
        }
    }

    /// The example of EIP-778 is signed right. It has no chain, so it says nothing
    /// here.
    #[test]
    fn example_of_the_specification() {
        let record = bytes(
            "f884b8407098ad865b00a582051940cb9cf36836572411a47278783077011599ed5cd16b76f2635f4e\
             234738f30813a89eb9137e3e3df5266e3a1f11df72ecf1145ccb9c01826964827634826970847f0000\
             0189736563703235366b31a103ca634cae0d49acb401d8a4c6b6fe8c55b70d115bf400769cc1400f32\
             58cd31388375647082765f",
        );
        let mut reader = Reader::of_list(&record).unwrap();
        let signature = reader.bytes().unwrap();
        let mut signed = Vec::new();
        put_list(&mut signed, reader.rest());
        let mut short = [0u8; 33];
        short.copy_from_slice(&record[record.len() - 33 - 7..record.len() - 7]);
        let key = expand(&short).unwrap();
        let (mut r, mut s) = ([0u8; 32], [0u8; 32]);
        r.copy_from_slice(&signature[..32]);
        s.copy_from_slice(&signature[32..]);
        let hash = keccak256(&signed);
        let found = [false, true].map(|odd| recover(&hash, &r, &s, odd));
        assert!(found.contains(&Some(key)));
        assert_eq!(read_record(&record, &key), None);
    }
}
