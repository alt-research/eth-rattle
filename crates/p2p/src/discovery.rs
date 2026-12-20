// How nodes find each other: the packets of Node Discovery v4.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use curves::recover;
use hashes::keccak256;
use rlp::{Reader, RlpError, put_bytes, put_list, put_u64};

use crate::random::Random;
use crate::rlpx::{Key, PublicKey};

type Hash = [u8; 32];

/// The largest packet.
pub const MOST_PACKET: usize = 1280;
/// How many nodes fit in one packet.
pub const NODES_IN_PACKET: usize = 12;
const HEAD_SIZE: usize = 32 + 65 + 1;

/// Later times than this aren't ones. Geth and Reth have them before all others, as
/// negative numbers.
const LATEST: u64 = i64::MAX as u64;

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
    /// Asks whether the receiver is there. It has the sender's port for connections, and
    /// the number of its record if it has one, as EIP-868 wants.
    Ping {
        tcp: u16,
        number: Option<u64>,
    },
    /// The answer, with the hash of the ping, the address and the port that it came from,
    /// and the number of the sender's record.
    Pong {
        ping: Hash,
        seen: Option<(IpAddr, u16)>,
        number: Option<u64>,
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

pub(crate) fn put_ip(out: &mut Vec<u8>, ip: &IpAddr) {
    match ip {
        IpAddr::V4(ip) => put_bytes(out, &ip.octets()),
        IpAddr::V6(ip) => put_bytes(out, &ip.octets()),
    }
}

/// Some nodes leave their own address empty.
pub(crate) fn read_ip(reader: &mut Reader) -> Result<Option<IpAddr>, RlpError> {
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

pub(crate) fn read_port(reader: &mut Reader) -> Result<u16, RlpError> {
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
        if let Packet::Ping { number, .. } | Packet::Pong { number, .. } = self {
            if let Some(number) = number {
                put_u64(&mut fields, *number);
            }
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
    let mut packet = match kind {
        PING => {
            reader.u64()?;
            let mut from = reader.list()?;
            read_ip(&mut from)?;
            read_port(&mut from)?;
            let tcp = read_port(&mut from)?;
            reader.list()?;
            Packet::Ping { tcp, number: None }
        }
        PONG => {
            let mut to = reader.list()?;
            let seen = match read_ip(&mut to)? {
                Some(ip) => Some((ip, read_port(&mut to)?)),
                None => None,
            };
            let ping = reader.hash()?;
            Packet::Pong {
                ping,
                seen,
                number: None,
            }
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
            return Ok((Packet::Record { request, record }, LATEST));
        }
        _ => return Err(RlpError::WrongLength),
    };
    let expires = reader.u64()?;
    if expires > LATEST {
        return Err(RlpError::WrongLength);
    }
    if let Packet::Ping { number, .. } | Packet::Pong { number, .. } = &mut packet {
        *number = reader.u64().ok();
    }
    Ok((packet, expires))
}

#[cfg(test)]
mod tests {
    use super::*;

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
            Packet::Ping {
                tcp: 30303,
                number: None,
            },
            Packet::Ping {
                tcp: 30303,
                number: Some(9),
            },
            Packet::Pong {
                ping: [5; 32],
                seen: Some((to.ip, to.udp)),
                number: Some(0),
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
            let (_, never) = packet.seal(&key, &own, &to, LATEST + 1, &mut random);
            assert_eq!(Signed::open(&never), None);
            let last = sealed.len() - 1;
            sealed[last] ^= 1;
            assert_eq!(Signed::open(&sealed), None);
        }
    }
}
