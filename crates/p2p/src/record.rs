// Node records, as of EIP-778, with the forks of a node's chain as of EIP-2124.

use std::net::IpAddr;

use curves::{expand, recover, shorten};
use hashes::keccak256;
use rlp::{Reader, RlpError, put_bytes, put_list, put_u64};

use crate::discovery::{Place, put_ip, read_ip, read_port};
use crate::eth::ForkId;
use crate::lists::base64;
use crate::random::Random;
use crate::rlpx::{Key, PublicKey};

pub const MOST_RECORD: usize = 300;
/// How a record starts as a text.
pub(crate) const NODE: &str = "enr:";
const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// What a node says about itself, and has signed.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Record {
    /// All of it, as the node has made it.
    pub bytes: Vec<u8>,
    /// The newest has the highest.
    pub number: u64,
    pub key: PublicKey,
    pub ip: Option<IpAddr>,
    /// The ports, which are 0 if it doesn't give them.
    pub udp: u16,
    pub tcp: u16,
    /// The fork of its chain. Nodes without one, such as consensus clients, have none.
    pub fork: Option<ForkId>,
}

/// Makes this node's record. Without an address it has no ports either.
pub fn make_record(
    key: &Key,
    place: &Place,
    fork: &ForkId,
    number: u64,
    random: &mut Random,
) -> Vec<u8> {
    let endpoint = (!place.ip.to_canonical().is_unspecified()).then_some(place);
    signed_record(key, endpoint, fork, number, random)
}

/// Some discovery-only bootnodes need the UDP fields even before we know our address.
/// Keep the unspecified IP so no peer takes its own loopback for our address.
pub fn make_boot_record(
    key: &Key,
    place: &Place,
    fork: &ForkId,
    number: u64,
    random: &mut Random,
) -> Vec<u8> {
    signed_record(key, Some(place), fork, number, random)
}

fn signed_record(
    key: &Key,
    endpoint: Option<&Place>,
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
    let six = endpoint.is_some_and(|place| place.ip.is_ipv6());
    if let Some(place) = endpoint {
        put_bytes(&mut content, if six { b"ip6" } else { b"ip" });
        put_ip(&mut content, &place.ip);
    }
    put_bytes(&mut content, b"secp256k1");
    put_bytes(&mut content, &shorten(&key.public));
    if let Some(place) = endpoint {
        if !place.ip.to_canonical().is_unspecified() {
            put_bytes(&mut content, if six { b"tcp6" } else { b"tcp" });
            put_u64(&mut content, place.tcp as u64);
        }
        put_bytes(&mut content, if six { b"udp6" } else { b"udp" });
        put_u64(&mut content, place.udp as u64);
    }
    sign_record(key, &content, random)
}

fn sign_record(key: &Key, content: &[u8], random: &mut Random) -> Vec<u8> {
    let mut signed = Vec::new();
    put_list(&mut signed, content);
    let made = key.sign(&keccak256(&signed), random);
    let mut signature = made.r.to_vec();
    signature.extend_from_slice(&made.s);
    let mut fields = Vec::new();
    put_bytes(&mut fields, &signature);
    fields.extend_from_slice(content);
    let mut out = Vec::new();
    put_list(&mut out, &fields);
    out
}

/// A record as a text, such as `enr:-IS4QH...`.
pub fn record_name(bytes: &[u8]) -> String {
    let mut out = String::from(NODE);
    for part in bytes.chunks(3) {
        let mut value = 0u32;
        for i in 0..3 {
            value = value << 8 | part.get(i).copied().unwrap_or(0) as u32;
        }
        // One byte takes two digits, and two take three.
        for i in 0..part.len() + 1 {
            out.push(DIGITS[(value >> (18 - 6 * i)) as usize % 64] as char);
        }
    }
    out
}

/// Whether the owner of `key` has signed this hash. The signature doesn't say which
/// of the two keys that fit it is meant.
pub(crate) fn is_signed(hash: &[u8; 32], signature: &[u8; 64], key: &PublicKey) -> bool {
    let (mut r, mut s) = ([0u8; 32], [0u8; 32]);
    r.copy_from_slice(&signature[..32]);
    s.copy_from_slice(&signature[32..]);
    recover(hash, &r, &s, false) == Some(*key) || recover(hash, &r, &s, true) == Some(*key)
}

fn read_fork(reader: &mut Reader) -> Result<ForkId, RlpError> {
    let mut id = reader.list()?.list()?;
    match id.bytes()?.try_into() {
        Ok(sum) => Ok(ForkId {
            sum,
            next: id.u64()?,
        }),
        Err(_) => Err(RlpError::WrongLength),
    }
}

impl Record {
    /// Reads a record from its text. Some write it with `=` at the end.
    pub fn read_name(text: &str) -> Option<Record> {
        let text = text.trim().strip_prefix(NODE)?.trim_end_matches('=');
        Record::read(&base64(text)?)
    }

    /// Reads a record and checks that its node has signed it.
    pub fn read(bytes: &[u8]) -> Option<Record> {
        if bytes.len() > MOST_RECORD {
            return None;
        }
        let mut reader = Reader::of_list(bytes).ok()?;
        let signature = reader.bytes().ok()?.try_into().ok()?;
        let content = reader.rest();
        let number = reader.u64().ok()?;
        let (mut key, mut fork, mut four, mut six) = (None, None, None, None);
        let mut has_scheme = false;
        let (mut udp, mut tcp, mut udp6, mut tcp6) = (0, 0, 0, 0);
        let mut last: &[u8] = &[];
        while !reader.is_empty() {
            let name = reader.bytes().ok()?;
            if name <= last {
                return None;
            }
            last = name;
            if name == b"id" {
                // How it is signed. There is only one way so far.
                has_scheme = reader.bytes().ok()? == b"v4";
            } else if name == b"eth" {
                fork = Some(read_fork(&mut reader).ok()?);
            } else if name == b"secp256k1" {
                let short: [u8; 33] = reader.bytes().ok()?.try_into().ok()?;
                key = Some(expand(&short)?);
            } else if name == b"ip" {
                four = read_ip(&mut reader).ok()?.filter(IpAddr::is_ipv4);
            } else if name == b"ip6" {
                six = read_ip(&mut reader).ok()?.filter(IpAddr::is_ipv6);
            } else if name == b"udp" {
                udp = read_port(&mut reader).ok()?;
            } else if name == b"tcp" {
                tcp = read_port(&mut reader).ok()?;
            } else if name == b"udp6" {
                udp6 = read_port(&mut reader).ok()?;
            } else if name == b"tcp6" {
                tcp6 = read_port(&mut reader).ok()?;
            } else {
                reader.raw().ok()?;
            }
        }
        // The ports without a 6 are for both if there are no others.
        if four.is_none() {
            udp = if udp6 != 0 { udp6 } else { udp };
            tcp = if tcp6 != 0 { tcp6 } else { tcp };
        }
        if !has_scheme {
            return None;
        }
        let key = key?;
        let mut signed = Vec::new();
        put_list(&mut signed, content);
        if !is_signed(&keccak256(&signed), &signature, &key) {
            return None;
        }
        Some(Record {
            bytes: bytes.to_vec(),
            number,
            key,
            ip: four.or(six),
            udp,
            tcp,
            fork,
        })
    }

    /// Where the node can be asked, if it says so.
    pub fn place(&self) -> Option<Place> {
        let ip = self.ip?.to_canonical();
        if ip.is_unspecified() || self.udp == 0 {
            return None;
        }
        Some(Place {
            ip,
            udp: self.udp,
            tcp: self.tcp,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    pub fn bytes(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn records_come_back() {
        let mut random = Random::new([4; 32]);
        let key = Key::fresh(&mut random);
        let fork = ForkId {
            sum: [0, 1, 2, 3],
            next: 9,
        };
        for ip in [
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::from([7; 16])),
        ] {
            let place = Place { ip, udp: 1, tcp: 2 };
            let made = make_record(&key, &place, &fork, 5, &mut random);
            let record = Record::read(&made).unwrap();
            assert_eq!(record.place(), Some(place));
            assert_eq!(
                (record.number, record.key, record.fork),
                (5, key.public, Some(fork))
            );
            for at in 0..made.len() {
                let mut changed = made.clone();
                changed[at] ^= 1;
                assert_eq!(Record::read(&changed), None, "byte {at}");
            }
        }
        let local = Ipv4Addr::LOCALHOST;
        let mapped = Place {
            ip: IpAddr::V6(local.to_ipv6_mapped()),
            udp: 30303,
            tcp: 30304,
        };
        let made = make_record(&key, &mapped, &fork, 5, &mut random);
        let record = Record::read(&made).unwrap();
        assert_eq!(record.ip, Some(mapped.ip));
        assert_eq!(
            record.place(),
            Some(Place {
                ip: IpAddr::V4(local),
                ..mapped
            })
        );
        let nowhere = Place {
            ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            udp: 1,
            tcp: 2,
        };
        let made = make_record(&key, &nowhere, &fork, 5, &mut random);
        let record = Record::read(&made).unwrap();
        assert_eq!((record.place(), record.tcp), (None, 0));
        assert_eq!(record.fork, Some(fork));
    }

    #[test]
    fn a_mapped_wildcard_has_no_public_endpoint() {
        let mut random = Random::new([5; 32]);
        let key = Key::fresh(&mut random);
        let fork = ForkId {
            sum: [0; 4],
            next: 0,
        };
        let place = Place {
            ip: "::ffff:0.0.0.0".parse().unwrap(),
            udp: 30303,
            tcp: 30304,
        };
        let made = make_record(&key, &place, &fork, 5, &mut random);
        let record = Record::read(&made).unwrap();
        assert_eq!((record.ip, record.udp, record.tcp), (None, 0, 0));
        let boot = make_boot_record(&key, &place, &fork, 4, &mut random);
        let boot = Record::read(&boot).unwrap();
        assert_eq!((boot.place(), boot.udp, boot.tcp), (None, place.udp, 0));
    }

    /// A record has to say how it is signed, and addresses have their own lengths.
    #[test]
    fn records_of_other_kinds() {
        let mut random = Random::new([5; 32]);
        let key = Key::fresh(&mut random);
        let mut make = |scheme: &[u8], name: &[u8], ip: &[u8]| {
            let mut content = Vec::new();
            put_u64(&mut content, 1);
            if !scheme.is_empty() {
                put_bytes(&mut content, b"id");
                put_bytes(&mut content, scheme);
            }
            put_bytes(&mut content, name);
            put_bytes(&mut content, ip);
            put_bytes(&mut content, b"secp256k1");
            put_bytes(&mut content, &shorten(&key.public));
            Record::read(&sign_record(&key, &content, &mut random))
        };
        assert!(make(b"v4", b"ip", &[7; 4]).unwrap().ip.is_some());
        assert!(make(b"v4", b"ip6", &[7; 16]).unwrap().ip.is_some());
        assert!(make(b"v4", b"ip", &[7; 16]).unwrap().ip.is_none());
        assert!(make(b"v4", b"ip6", &[7; 4]).unwrap().ip.is_none());
        assert_eq!(make(b"", b"ip", &[7; 4]), None);
        assert_eq!(make(b"v5", b"ip", &[7; 4]), None);
    }

    /// The example of EIP-778, which has no chain.
    #[test]
    fn example_of_the_specification() {
        let name = "enr:-IS4QHCYrYZbAKWCBRlAy5zzaDZXJBGkcnh4MHcBFZntXNFrdvJjX04jRzjzCBOonrkTfj499SZ\
            uOh8R33Ls8RRcy5wBgmlkgnY0gmlwhH8AAAGJc2VjcDI1NmsxoQPKY0yuDUmstAHYpMa2_oxVtw0RW_QAdpzBQA8yWM0\
            xOIN1ZHCCdl8";
        let record = Record::read(&bytes(
            "f884b8407098ad865b00a582051940cb9cf36836572411a47278783077011599ed5cd16b76f2635f4e\
             234738f30813a89eb9137e3e3df5266e3a1f11df72ecf1145ccb9c01826964827634826970847f0000\
             0189736563703235366b31a103ca634cae0d49acb401d8a4c6b6fe8c55b70d115bf400769cc1400f32\
             58cd31388375647082765f",
        ))
        .unwrap();
        let place = Place {
            ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            udp: 30303,
            tcp: 0,
        };
        assert_eq!(record.place(), Some(place));
        assert_eq!((record.number, record.fork), (1, None));
        assert_eq!(record_name(&record.bytes), name);
        assert_eq!(Record::read_name(name), Some(record.clone()));
        assert_eq!(
            Record::read_name(&format!(" {name}== ")),
            Some(record.clone())
        );
        assert_eq!(Record::read_name(&name[4..]), None);
        assert_eq!(Record::read_name(&name[..name.len() - 1]), None);
        assert_eq!(Record::read_name(&name.replace("QHC", "QHD")), None);
        assert_eq!(
            keccak256(&record.key).to_vec(),
            bytes("a448f24c6d18e575453db13171562b71999873db5b286df957af199ec94617f7")
        );
    }
}
