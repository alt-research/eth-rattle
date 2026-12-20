// How nodes find each other: the packets of Node Discovery v5.1. They are encrypted,
// with keys that two nodes agree on as soon as one can't read what the other sends.

use std::net::IpAddr;

use curves::{expand, shorten};
use hashes::{hmac_sha256, keccak256, sha256};
use rlp::{Reader, RlpError, put_bytes, put_list, put_u64};

use crate::aes::Stream;
use crate::discovery::{MOST_PACKET, put_ip, read_ip, read_port};
use crate::random::Random;
use crate::record::is_signed;
use crate::rlpx::{Key, PublicKey};
use crate::{Record, gcm};

/// The hash of a node's key.
pub type Id = [u8; 32];
pub type Nonce = [u8; 12];
type Cipher = [u8; 16];

const PROTOCOL: &[u8; 6] = b"discv5";
const VERSION: [u8; 2] = [0, 1];
const MASK_SIZE: usize = 16;
/// The protocol, the version, the kind, the nonce, and the size of what follows.
const HEAD_SIZE: usize = 6 + 2 + 1 + 12 + 2;
const LEAST_PACKET: usize = 63;
const SIGNATURE_SIZE: usize = 64;
const KEY_SIZE: usize = 33;
/// The sizes of an id, of a signature and of a key.
const LOGIN_SIZE: usize = 34 + SIGNATURE_SIZE + KEY_SIZE;
/// The longest name of a request.
const MOST_NAME: usize = 8;
/// So many records surely fit in one packet.
pub const RECORDS_IN_PACKET: usize = 3;

const ORDINARY: u8 = 0;
const CHALLENGE: u8 = 1;
const LOGIN: u8 = 2;

const PING: u8 = 1;
const PONG: u8 = 2;
const FIND: u8 = 3;
const NODES: u8 = 4;
const TALK: u8 = 5;
const TALK_ANSWER: u8 = 6;

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Message {
    /// Asks whether the receiver is there. It has the number of the sender's record.
    Ping(u64),
    /// The answer, with the number of the record, and where the ping came from.
    Pong { number: u64, seen: (IpAddr, u16) },
    /// Asks for nodes at these distances from the receiver, where 0 is itself.
    Find(Vec<u64>),
    /// Some of the records, in one of `total` packets.
    Nodes { total: u64, records: Vec<Vec<u8>> },
    /// Asks something in another protocol, of which this client knows none.
    Talk,
    /// The answer to that, which is empty.
    TalkAnswer,
}

impl Message {
    /// `name` is that of the request.
    pub fn encode(&self, name: &[u8]) -> Vec<u8> {
        let mut fields = Vec::new();
        put_bytes(&mut fields, name);
        let mut items = Vec::new();
        let kind = match self {
            Message::Ping(number) => {
                put_u64(&mut fields, *number);
                PING
            }
            Message::Pong { number, seen } => {
                put_u64(&mut fields, *number);
                put_ip(&mut fields, &seen.0);
                put_u64(&mut fields, seen.1 as u64);
                PONG
            }
            Message::Find(distances) => {
                for distance in distances {
                    put_u64(&mut items, *distance);
                }
                put_list(&mut fields, &items);
                FIND
            }
            Message::Nodes { total, records } => {
                put_u64(&mut fields, *total);
                for record in records {
                    items.extend_from_slice(record);
                }
                put_list(&mut fields, &items);
                NODES
            }
            Message::Talk => {
                put_bytes(&mut fields, &[]);
                put_bytes(&mut fields, &[]);
                TALK
            }
            Message::TalkAnswer => {
                put_bytes(&mut fields, &[]);
                TALK_ANSWER
            }
        };
        let mut out = vec![kind];
        put_list(&mut out, &fields);
        out
    }

    /// Reads a message and the name of its request.
    pub fn decode(bytes: &[u8]) -> Result<(Message, Vec<u8>), RlpError> {
        let (kind, data) = match bytes.split_first() {
            Some(parts) => parts,
            None => return Err(RlpError::WrongLength),
        };
        let mut reader = Reader::new(data).list()?;
        let name = reader.bytes()?;
        if name.len() > MOST_NAME {
            return Err(RlpError::WrongLength);
        }
        let message = match *kind {
            PING => Message::Ping(reader.u64()?),
            PONG => {
                let number = reader.u64()?;
                let ip = read_ip(&mut reader)?.ok_or(RlpError::WrongLength)?;
                let seen = (ip, read_port(&mut reader)?);
                Message::Pong { number, seen }
            }
            FIND => {
                let mut items = reader.list()?;
                let mut distances = Vec::new();
                while !items.is_empty() {
                    distances.push(items.u64()?);
                }
                Message::Find(distances)
            }
            NODES => {
                let total = reader.u64()?;
                let mut items = reader.list()?;
                let mut records = Vec::new();
                while !items.is_empty() {
                    records.push(items.raw()?.to_vec());
                }
                Message::Nodes { total, records }
            }
            TALK => Message::Talk,
            TALK_ANSWER => Message::TalkAnswer,
            _ => return Err(RlpError::WrongLength),
        };
        Ok((message, name.to_vec()))
    }
}

// Packets.

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Kind {
    /// A message from this node, with the keys agreed on before.
    Ordinary(Id),
    /// The sender couldn't read the packet with the same nonce. It has this record
    /// of the receiver, or 0 for none.
    Challenge { number: u64 },
    /// The answer to a challenge, which has a message too.
    Login(Box<Login>),
}

/// How a node proves that it has its key.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Login {
    pub from: Id,
    signature: [u8; SIGNATURE_SIZE],
    /// A key made for this, from which both get the keys for their messages.
    key: [u8; KEY_SIZE],
    /// It is empty if the other node has the newest.
    pub record: Vec<u8>,
}

/// A packet whose message is still encrypted.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Packet {
    pub nonce: Nonce,
    pub kind: Kind,
    /// All before the message, unmasked. Of a challenge, this is what is signed.
    pub head: Vec<u8>,
    message: Vec<u8>,
}

/// The keys of two nodes for what they send and read.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Session {
    send: Cipher,
    read: Cipher,
}

impl Packet {
    /// Reads a packet for this node. Anything else, such as a packet of the older
    /// protocol, gives nothing.
    pub fn open(bytes: &[u8], own: &Id) -> Option<Packet> {
        if bytes.len() < LEAST_PACKET || bytes.len() > MOST_PACKET {
            return None;
        }
        let mut head = bytes[..MASK_SIZE + HEAD_SIZE].to_vec();
        let mut mask = mask(own, &bytes[..MASK_SIZE]);
        mask.apply(&mut head[MASK_SIZE..]);
        let fixed = &head[MASK_SIZE..];
        if fixed[..6] != PROTOCOL[..] || fixed[6..8] != VERSION {
            return None;
        }
        let flag = fixed[8];
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&fixed[9..21]);
        let size = fixed[21] as usize * 256 + fixed[22] as usize;
        let rest = &bytes[MASK_SIZE + HEAD_SIZE..];
        if size > rest.len() {
            return None;
        }
        let (data, message) = rest.split_at(size);
        let mut data = data.to_vec();
        mask.apply(&mut data);
        head.extend_from_slice(&data);
        let mut from = [0u8; 32];
        let kind = match flag {
            ORDINARY if size == 32 => {
                from.copy_from_slice(&data);
                Kind::Ordinary(from)
            }
            CHALLENGE if size == 24 && message.is_empty() => {
                let mut number = [0u8; 8];
                number.copy_from_slice(&data[16..]);
                let number = u64::from_be_bytes(number);
                Kind::Challenge { number }
            }
            LOGIN if size >= LOGIN_SIZE => {
                if data[32] as usize != SIGNATURE_SIZE || data[33] as usize != KEY_SIZE {
                    return None;
                }
                from.copy_from_slice(&data[..32]);
                let mut signature = [0u8; SIGNATURE_SIZE];
                signature.copy_from_slice(&data[34..34 + SIGNATURE_SIZE]);
                let mut key = [0u8; KEY_SIZE];
                key.copy_from_slice(&data[34 + SIGNATURE_SIZE..LOGIN_SIZE]);
                Kind::Login(Box::new(Login {
                    from,
                    signature,
                    key,
                    record: data[LOGIN_SIZE..].to_vec(),
                }))
            }
            _ => return None,
        };
        Some(Packet {
            nonce,
            kind,
            head,
            message: message.to_vec(),
        })
    }

    /// Decrypts the message.
    pub fn read(&self, session: &Session) -> Option<Vec<u8>> {
        gcm::open(&session.read, &self.nonce, &self.head, &self.message)
    }
}

/// What hides the head of a packet for a node.
fn mask(to: &Id, start: &[u8]) -> Stream {
    let mut first = [0u8; MASK_SIZE];
    first.copy_from_slice(start);
    Stream::new(&to[..16], &first)
}

fn make_head(start: &[u8; MASK_SIZE], flag: u8, nonce: &Nonce, data: &[u8]) -> Vec<u8> {
    let mut head = start.to_vec();
    head.extend_from_slice(PROTOCOL);
    head.extend_from_slice(&VERSION);
    head.push(flag);
    head.extend_from_slice(nonce);
    head.extend_from_slice(&(data.len() as u16).to_be_bytes());
    head.extend_from_slice(data);
    head
}

/// Masks the head and puts the message after it.
fn join(to: &Id, head: &[u8], message: &[u8]) -> Vec<u8> {
    let mut out = head.to_vec();
    mask(to, &head[..MASK_SIZE]).apply(&mut out[MASK_SIZE..]);
    out.extend_from_slice(message);
    out
}

fn start(random: &mut Random) -> [u8; MASK_SIZE] {
    let mut out = [0u8; MASK_SIZE];
    out.copy_from_slice(&random.take()[..MASK_SIZE]);
    out
}

/// A packet with a message for a node that has the same keys.
pub fn ordinary(
    from: &Id,
    to: &Id,
    session: &Session,
    nonce: &Nonce,
    message: &[u8],
    random: &mut Random,
) -> Vec<u8> {
    let head = make_head(&start(random), ORDINARY, nonce, from);
    let message = gcm::seal(&session.send, nonce, &head, message);
    join(to, &head, &message)
}

/// A packet that nobody can read, so that the other node answers with a challenge.
pub fn opening(from: &Id, to: &Id, nonce: &Nonce, random: &mut Random) -> Vec<u8> {
    let head = make_head(&start(random), ORDINARY, nonce, from);
    join(to, &head, &random.take())
}

/// A challenge for the sender of a packet with this nonce, and its head, which is
/// needed for the answer. `number` is that of its newest known record.
pub fn challenge(to: &Id, nonce: &Nonce, number: u64, random: &mut Random) -> (Vec<u8>, Vec<u8>) {
    let mut data = start(random).to_vec();
    data.extend_from_slice(&number.to_be_bytes());
    let head = make_head(&start(random), CHALLENGE, nonce, &data);
    (join(to, &head, &[]), head)
}

/// The keys of the one who was challenged, and of the one who did that.
fn agree(shared: &PublicKey, from: &Id, to: &Id, challenge: &[u8]) -> (Cipher, Cipher) {
    let secret = hmac_sha256(challenge, &shorten(shared));
    let mut info = b"discovery v5 key agreement".to_vec();
    info.extend_from_slice(from);
    info.extend_from_slice(to);
    info.push(1);
    let keys = hmac_sha256(&secret, &info);
    let (mut first, mut second) = ([0u8; 16], [0u8; 16]);
    first.copy_from_slice(&keys[..16]);
    second.copy_from_slice(&keys[16..]);
    (first, second)
}

/// What a node signs to prove who it is.
fn proof(challenge: &[u8], key: &[u8; KEY_SIZE], to: &Id) -> [u8; 32] {
    let mut text = b"discovery v5 identity proof".to_vec();
    text.extend_from_slice(challenge);
    text.extend_from_slice(key);
    text.extend_from_slice(to);
    sha256(&text)
}

/// Answers a challenge of the node with the key `to`, whose head is `challenge`,
/// with a message, and this node's record if the other lacks that. Both have the keys
/// of the session then.
pub fn log_in(
    key: &Key,
    to: &PublicKey,
    challenge: &[u8],
    record: &[u8],
    nonce: &Nonce,
    message: &[u8],
    random: &mut Random,
) -> Option<(Vec<u8>, Session)> {
    let (from, to_id) = (keccak256(&key.public), keccak256(to));
    let fresh = Key::fresh(random);
    let shared = fresh.share_point(to, random)?;
    let (send, read) = agree(&shared, &from, &to_id, challenge);
    let session = Session { send, read };
    let short = shorten(&fresh.public);
    let signature = key.sign(&proof(challenge, &short, &to_id), random);
    let mut data = from.to_vec();
    data.push(SIGNATURE_SIZE as u8);
    data.push(KEY_SIZE as u8);
    data.extend_from_slice(&signature.r);
    data.extend_from_slice(&signature.s);
    data.extend_from_slice(&short);
    data.extend_from_slice(record);
    let head = make_head(&start(random), LOGIN, nonce, &data);
    let message = gcm::seal(&session.send, nonce, &head, message);
    Some((join(&to_id, &head, &message), session))
}

impl Login {
    /// The record in it, if that is really the sender's.
    pub fn record(&self) -> Option<Record> {
        let record = Record::read(&self.record)?;
        if keccak256(&record.key) == self.from {
            Some(record)
        } else {
            None
        }
    }

    /// Checks that the sender has the key `from`, and gives the keys for its messages.
    /// `challenge` is the head of the packet that it answers.
    pub fn check(
        &self,
        key: &Key,
        from: &PublicKey,
        challenge: &[u8],
        random: &mut Random,
    ) -> Option<Session> {
        let own = keccak256(&key.public);
        if !is_signed(&proof(challenge, &self.key, &own), &self.signature, from) {
            return None;
        }
        let shared = key.share_point(&expand(&self.key)?, random)?;
        let (read, send) = agree(&shared, &self.from, &own, challenge);
        Some(Session { send, read })
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::record::tests::bytes;

    const SECRET_A: &str = "eef77acb6c6a6eebc5b363a475ac583ec7eccdb42b6481424c60f59aa326547f";
    const SECRET_B: &str = "66fb62bfbd66b9177a138c1e5cddbe4f7c30c343e94e68df8769459cb1cde628";
    /// The challenge of the vectors without the number of the record.
    const CHALLENGE: &str = "000000000000000000000000000000006469736376350001010102030405060708\
                             090a0b0c00180102030405060708090a0b0c0d0e0f10";

    fn key(secret: &str) -> Key {
        Key::new(bytes(secret).try_into().unwrap(), &mut Random::new([1; 32])).unwrap()
    }

    /// The packets in the specification, which a sends to b.
    #[test]
    fn known_packets() {
        let (a, b) = (key(SECRET_A), key(SECRET_B));
        let (from, to) = (keccak256(&a.public), keccak256(&b.public));
        assert_eq!(from[..4], [0xaa, 0xaa, 0x84, 0x19]);
        let ping = |number| (Message::Ping(number), vec![0, 0, 0, 1]);

        let sealed = bytes(
            "00000000000000000000000000000000088b3d4342774649325f313964a39e55\
             ea96c005ad52be8c7560413a7008f16c9e6d2f43bbea8814a546b7409ce783d3\
             4c4f53245d08dab84102ed931f66d1492acb308fa1c6715b9d139b81acbdcc",
        );
        let packet = Packet::open(&sealed, &to).unwrap();
        assert_eq!(packet.nonce, [0xff; 12]);
        assert_eq!(packet.kind, Kind::Ordinary(from));
        let session = Session {
            send: [0; 16],
            read: [0; 16],
        };
        let text = packet.read(&session).unwrap();
        assert_eq!(Message::decode(&text).unwrap(), ping(2));
        assert_eq!(Message::Ping(2).encode(&[0, 0, 0, 1]), text);
        let head = make_head(&[0; 16], ORDINARY, &[0xff; 12], &from);
        assert_eq!(head, packet.head);
        let message = gcm::seal(&[0; 16], &[0xff; 12], &head, &text);
        assert_eq!(join(&to, &head, &message), sealed);
        assert_eq!(Packet::open(&sealed, &from), None);

        let packet = Packet::open(
            &bytes(
                "00000000000000000000000000000000088b3d434277464933a1ccc59f5967ad\
                 1d6035f15e528627dde75cd68292f9e6c27d6b66c8100a873fcbaed4e16b8d",
            ),
            &to,
        )
        .unwrap();
        assert_eq!(packet.kind, Kind::Challenge { number: 0 });
        assert_eq!(packet.nonce, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
        assert_eq!(
            packet.head,
            bytes(&format!("{CHALLENGE}{}", "0".repeat(16)))
        );

        let logins = [
            (
                1,
                "00000000000000000000000000000000088b3d4342774649305f313964a39e55\
                 ea96c005ad521d8c7560413a7008f16c9e6d2f43bbea8814a546b7409ce783d3\
                 4c4f53245d08da4bb252012b2cba3f4f374a90a75cff91f142fa9be3e0a5f3ef\
                 268ccb9065aeecfd67a999e7fdc137e062b2ec4a0eb92947f0d9a74bfbf44dfb\
                 a776b21301f8b65efd5796706adff216ab862a9186875f9494150c4ae06fa4d1\
                 f0396c93f215fa4ef524f1eadf5f0f4126b79336671cbcf7a885b1f8bd2a5d83\
                 9cf8",
            ),
            (
                0,
                "00000000000000000000000000000000088b3d4342774649305f313964a39e55\
                 ea96c005ad539c8c7560413a7008f16c9e6d2f43bbea8814a546b7409ce783d3\
                 4c4f53245d08da4bb23698868350aaad22e3ab8dd034f548a1c43cd246be9856\
                 2fafa0a1fa86d8e7a3b95ae78cc2b988ded6a5b59eb83ad58097252188b902b2\
                 1481e30e5e285f19735796706adff216ab862a9186875f9494150c4ae06fa4d1\
                 f0396c93f215fa4ef524e0ed04c3c21e39b1868e1ca8105e585ec17315e755e6\
                 cfc4dd6cb7fd8e1a1f55e49b4b5eb024221482105346f3c82b15fdaae36a3bb1\
                 2a494683b4a3c7f2ae41306252fed84785e2bbff3b022812d0882f06978df84a\
                 80d443972213342d04b9048fc3b1d5fcb1df0f822152eced6da4d3f6df27e70e\
                 4539717307a0208cd208d65093ccab5aa596a34d7511401987662d8cf62b1394\
                 71",
            ),
        ];
        let mut random = Random::new([2; 32]);
        for (number, sealed) in logins {
            let packet = Packet::open(&bytes(sealed), &to).unwrap();
            let login = match &packet.kind {
                Kind::Login(login) => login,
                kind => panic!("{kind:?}"),
            };
            assert_eq!(login.from, from);
            // The second has a's record too.
            let record = login.record();
            assert_eq!(record.map(|record| record.key).is_some(), number == 0);
            let head = bytes(&format!("{CHALLENGE}{number:016x}"));
            let session = login.check(&b, &a.public, &head, &mut random).unwrap();
            let text = packet.read(&session).unwrap();
            assert_eq!(Message::decode(&text).unwrap(), ping(1));
            // Another challenge, or another node, isn't what was signed.
            let other = bytes(&format!("{CHALLENGE}{:016x}", 7));
            assert_eq!(login.check(&b, &a.public, &other, &mut random), None);
            assert_eq!(login.check(&b, &b.public, &head, &mut random), None);
        }
    }

    /// The keys and the signature in the specification.
    #[test]
    fn known_agreement() {
        let fresh = key("fb757dc581730490a1d7a00deea65e9b1936924caaea8f44d476014856b68736");
        let mut random = Random::new([3; 32]);
        let mut share = |key: &str| {
            let key = expand(&bytes(key).try_into().unwrap()).unwrap();
            fresh.share_point(&key, &mut random).unwrap()
        };
        let shared = share("039961e4c2356d61bedb83052c115d311acb3a96f5777296dcf297351130266231");
        assert_eq!(
            shorten(&shared).to_vec(),
            bytes("033b11a2a1f214567e1537ce5e509ffd9b21373247f2a3ff6841f4976f53165e7e")
        );

        let (a, b) = (key(SECRET_A), key(SECRET_B));
        let (from, to) = (keccak256(&a.public), keccak256(&b.public));
        let challenge = bytes(&format!("{CHALLENGE}{}", "0".repeat(16)));
        let shared = share("0317931e6e0840220642f230037d285d122bc59063221ef3226b1f403ddc69ca91");
        let (first, second) = agree(&shared, &from, &to, &challenge);
        assert_eq!(first.to_vec(), bytes("dccc82d81bd610f4f76d3ebe97a40571"));
        assert_eq!(second.to_vec(), bytes("ac74bb8773749920b0d3a8881c173ec5"));

        let short = bytes("039961e4c2356d61bedb83052c115d311acb3a96f5777296dcf297351130266231");
        let hash = proof(&challenge, &short.try_into().unwrap(), &to);
        let signature = bytes(
            "94852a1e2318c4e5e9d422c98eaf19d1d90d876b29cd06ca7cb7546d0fff7b48\
             4fe86c09a064fe72bdbef73ba8e9c34df0cd2b53e9d65528c2c7f336d5dfc6e6",
        );
        assert!(is_signed(
            &hash,
            &signature.try_into().unwrap(),
            &fresh.public
        ));
    }

    /// Two nodes agree on keys, and then use them in both directions.
    #[test]
    fn nodes_agree() {
        let mut random = Random::new([5; 32]);
        let (a, b) = (Key::fresh(&mut random), Key::fresh(&mut random));
        let (from, to) = (keccak256(&a.public), keccak256(&b.public));
        let first = opening(&from, &to, &[1; 12], &mut random);
        let first = Packet::open(&first, &to).unwrap();
        let (sent, kept) = challenge(&from, &first.nonce, 0, &mut random);
        let asked = Packet::open(&sent, &from).unwrap();
        assert_eq!((asked.nonce, &asked.head), ([1; 12], &kept));

        let question = Message::Find(vec![256, 255, 0]).encode(&[9]);
        let (sent, of_a) = log_in(
            &a,
            &b.public,
            &asked.head,
            &[],
            &[2; 12],
            &question,
            &mut random,
        )
        .unwrap();
        let packet = Packet::open(&sent, &to).unwrap();
        let of_b = match &packet.kind {
            Kind::Login(login) => login.check(&b, &a.public, &kept, &mut random).unwrap(),
            kind => panic!("{kind:?}"),
        };
        assert_eq!(packet.read(&of_b), Some(question));

        let seen = (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 30303);
        let messages = [
            Message::Pong { number: 3, seen },
            Message::Nodes {
                total: 2,
                records: vec![vec![0xc1, 1]; 3],
            },
            Message::Talk,
            Message::TalkAnswer,
        ];
        for message in messages {
            let text = message.encode(&[7; 8]);
            let sent = ordinary(&to, &from, &of_b, &[3; 12], &text, &mut random);
            let packet = Packet::open(&sent, &from).unwrap();
            assert_eq!(packet.read(&of_a), Some(text.clone()));
            assert_eq!(packet.read(&of_b), None);
            assert_eq!(Message::decode(&text).unwrap(), (message, vec![7; 8]));
        }
        assert!(Message::decode(&Message::Talk.encode(&[7; 9])).is_err());
    }
}
