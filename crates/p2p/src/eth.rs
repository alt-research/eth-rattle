// The messages between execution clients: those of every connection, and those of
// `eth` in the versions 69 to 71.

use rlp::{Reader, RlpError, put_bytes, put_list, put_u64};

use crate::rlpx::PublicKey;

type Hash = [u8; 32];

pub const HELLO: u64 = 0;
pub const DISCONNECT: u64 = 1;
pub const PING: u64 = 2;
pub const PONG: u64 = 3;
/// Where the numbers of `eth` start.
const ETH: u64 = 16;
pub const STATUS: u64 = ETH;
pub const TRANSACTIONS: u64 = ETH + 2;
pub const GET_HEADERS: u64 = ETH + 3;
pub const HEADERS: u64 = ETH + 4;
pub const GET_BODIES: u64 = ETH + 5;
pub const BODIES: u64 = ETH + 6;
pub const NEW_TRANSACTIONS: u64 = ETH + 8;
pub const GET_TRANSACTIONS: u64 = ETH + 9;
pub const POOLED_TRANSACTIONS: u64 = ETH + 10;
pub const GET_RECEIPTS: u64 = ETH + 15;
pub const RECEIPTS: u64 = ETH + 16;
pub const RANGE: u64 = ETH + 17;
pub const GET_ACCESS_LISTS: u64 = ETH + 18;
pub const ACCESS_LISTS: u64 = ETH + 19;

/// The versions of `eth` that this node speaks.
pub const VERSIONS: [u64; 3] = [69, 70, 71];
const BASE_VERSION: u64 = 5;

pub fn list(fields: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    put_list(&mut out, fields);
    out
}

/// The first message of both sides.
pub struct Hello {
    pub name: String,
    /// The names and versions of what the node speaks.
    pub protocols: Vec<(String, u64)>,
    pub port: u64,
    pub key: PublicKey,
}

fn to_text(bytes: &[u8]) -> String {
    // What a peer says of itself goes into the log.
    let mut out = String::new();
    for byte in bytes.iter().take(64) {
        let is_plain = *byte > 0x20 && *byte < 0x7f;
        out.push(if is_plain { *byte as char } else { '_' });
    }
    out
}

impl Hello {
    pub fn encode(name: &str, port: u64, key: &PublicKey) -> Vec<u8> {
        let mut protocols = Vec::new();
        for version in VERSIONS {
            let mut one = Vec::new();
            put_bytes(&mut one, b"eth");
            put_u64(&mut one, version);
            put_list(&mut protocols, &one);
        }
        let mut fields = Vec::new();
        put_u64(&mut fields, BASE_VERSION);
        put_bytes(&mut fields, name.as_bytes());
        put_list(&mut fields, &protocols);
        put_u64(&mut fields, port);
        put_bytes(&mut fields, key);
        list(&fields)
    }

    pub fn decode(payload: &[u8]) -> Result<Hello, RlpError> {
        let mut fields = Reader::new(payload).list()?;
        fields.u64()?;
        let name = to_text(fields.bytes()?);
        let mut items = fields.list()?;
        let mut protocols = Vec::new();
        while !items.is_empty() {
            let mut one = items.list()?;
            protocols.push((to_text(one.bytes()?), one.u64()?));
        }
        let port = fields.u64()?;
        let key = fields
            .bytes()?
            .try_into()
            .map_err(|_| RlpError::WrongLength)?;
        Ok(Hello {
            name,
            protocols,
            port,
            key,
        })
    }

    /// The newest version of `eth` that both speak.
    pub fn version(&self) -> Option<u64> {
        let mut best = None;
        for (name, version) in &self.protocols {
            if name == "eth" && VERSIONS.contains(version) && best.is_none_or(|b| b < *version) {
                best = Some(*version);
            }
        }
        best
    }
}

/// Why a node ends a connection, as a number.
pub fn read_reason(payload: &[u8]) -> u64 {
    let mut reader = Reader::new(payload);
    let found = match reader.next_is_list() {
        true => reader.list().and_then(|mut fields| fields.u64()),
        false => reader.u64(),
    };
    found.unwrap_or(0)
}

pub fn reason(number: u64) -> Vec<u8> {
    let mut fields = Vec::new();
    put_u64(&mut fields, number);
    list(&fields)
}

/// Which chain a node has.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Status {
    pub version: u64,
    pub network: u64,
    pub first: Hash,
    pub fork: ForkId,
    /// The oldest and the newest block that others can get from it.
    pub oldest: u64,
    pub newest: u64,
    pub newest_hash: Hash,
}

impl Status {
    pub fn encode(&self) -> Vec<u8> {
        let mut fork = Vec::new();
        put_bytes(&mut fork, &self.fork.sum);
        put_u64(&mut fork, self.fork.next);
        let mut fields = Vec::new();
        put_u64(&mut fields, self.version);
        put_u64(&mut fields, self.network);
        put_bytes(&mut fields, &self.first);
        put_list(&mut fields, &fork);
        put_u64(&mut fields, self.oldest);
        put_u64(&mut fields, self.newest);
        put_bytes(&mut fields, &self.newest_hash);
        list(&fields)
    }

    pub fn decode(payload: &[u8]) -> Result<Status, RlpError> {
        let mut fields = Reader::new(payload).list()?;
        let version = fields.u64()?;
        let network = fields.u64()?;
        let first = fields.hash()?;
        let mut fork = fields.list()?;
        let sum = fork
            .bytes()?
            .try_into()
            .map_err(|_| RlpError::WrongLength)?;
        let next = fork.u64()?;
        Ok(Status {
            version,
            network,
            first,
            fork: ForkId { sum, next },
            oldest: fields.u64()?,
            newest: fields.u64()?,
            newest_hash: fields.hash()?,
        })
    }
}

/// The oldest and the newest block of a node that has changed them.
pub fn range(oldest: u64, newest: u64, hash: &Hash) -> Vec<u8> {
    let mut fields = Vec::new();
    put_u64(&mut fields, oldest);
    put_u64(&mut fields, newest);
    put_bytes(&mut fields, hash);
    list(&fields)
}

pub fn read_range(payload: &[u8]) -> Result<(u64, u64), RlpError> {
    let mut fields = Reader::new(payload).list()?;
    Ok((fields.u64()?, fields.u64()?))
}

// Which forks a chain has had, from EIP-2124.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ForkId {
    /// A sum of the first block and the forks up to now.
    pub sum: [u8; 4],
    /// The time of the next fork, if one is known.
    pub next: u64,
}

/// CRC-32 of more bytes after those with the sum `before`.
fn crc32(before: u32, bytes: &[u8]) -> u32 {
    let mut sum = !before;
    for byte in bytes {
        sum ^= *byte as u32;
        let mut i = 0;
        while i < 8 {
            sum = sum >> 1 ^ if sum & 1 == 1 { 0xedb88320 } else { 0 };
            i += 1;
        }
    }
    !sum
}

/// All fork IDs that a chain has in turn. `forks` are the times of its forks after
/// its first block, from the oldest to the newest.
pub fn fork_ids(first: &Hash, forks: &[u64]) -> Vec<ForkId> {
    let mut sum = crc32(0, first);
    let mut out = Vec::with_capacity(forks.len() + 1);
    for time in forks {
        out.push(ForkId {
            sum: sum.to_be_bytes(),
            next: *time,
        });
        sum = crc32(sum, &time.to_be_bytes());
    }
    out.push(ForkId {
        sum: sum.to_be_bytes(),
        next: 0,
    });
    out
}

// Requests, each with a number that the answer has too.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Start {
    Hash(Hash),
    Number(u64),
}

/// Which headers somebody wants.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HeaderRequest {
    pub start: Start,
    pub count: u64,
    /// How many are left out between two.
    pub skip: u64,
    /// Whether they go to older blocks.
    pub is_back: bool,
}

impl HeaderRequest {
    pub fn encode(&self, id: u64) -> Vec<u8> {
        let mut request = Vec::new();
        match &self.start {
            Start::Hash(hash) => put_bytes(&mut request, hash),
            Start::Number(number) => put_u64(&mut request, *number),
        }
        put_u64(&mut request, self.count);
        put_u64(&mut request, self.skip);
        put_u64(&mut request, self.is_back as u64);
        let mut fields = Vec::new();
        put_u64(&mut fields, id);
        put_list(&mut fields, &request);
        list(&fields)
    }

    pub fn decode(payload: &[u8]) -> Result<(u64, HeaderRequest), RlpError> {
        let mut fields = Reader::new(payload).list()?;
        let id = fields.u64()?;
        let mut request = fields.list()?;
        let mut start = Reader::new(request.raw()?);
        let mut copy = Reader::new(start.rest());
        let start = match copy.hash() {
            Ok(hash) => Start::Hash(hash),
            Err(_) => Start::Number(start.u64()?),
        };
        Ok((
            id,
            HeaderRequest {
                start,
                count: request.u64()?,
                skip: request.u64()?,
                is_back: request.u64()? != 0,
            },
        ))
    }
}

/// A request for what belongs to these hashes.
pub fn ask_for(id: u64, hashes: &[Hash]) -> Vec<u8> {
    let mut items = Vec::with_capacity(33 * hashes.len());
    for hash in hashes {
        put_bytes(&mut items, hash);
    }
    let mut fields = Vec::new();
    put_u64(&mut fields, id);
    put_list(&mut fields, &items);
    list(&fields)
}

fn read_hashes(mut items: Reader, most: usize) -> Result<Vec<Hash>, RlpError> {
    let mut out = Vec::new();
    while !items.is_empty() && out.len() < most {
        out.push(items.hash()?);
    }
    Ok(out)
}

/// The number of such a request, and the first `most` hashes.
pub fn read_ask_for(payload: &[u8], most: usize) -> Result<(u64, Vec<Hash>), RlpError> {
    let mut fields = Reader::new(payload).list()?;
    Ok((fields.u64()?, read_hashes(fields.list()?, most)?))
}

/// The same for receipts, which since version 70 can start in the middle of the
/// first block.
pub fn read_ask_for_receipts(
    payload: &[u8],
    version: u64,
    most: usize,
) -> Result<(u64, u64, Vec<Hash>), RlpError> {
    let mut fields = Reader::new(payload).list()?;
    let id = fields.u64()?;
    let first = if version >= 70 { fields.u64()? } else { 0 };
    Ok((id, first, read_hashes(fields.list()?, most)?))
}

/// An answer from encoded items.
pub fn answer(id: u64, items: &[u8]) -> Vec<u8> {
    let mut fields = Vec::new();
    put_u64(&mut fields, id);
    put_list(&mut fields, items);
    list(&fields)
}

/// The same for receipts. `is_partial` says that the last block has more.
pub fn answer_receipts(id: u64, version: u64, is_partial: bool, items: &[u8]) -> Vec<u8> {
    let mut fields = Vec::new();
    put_u64(&mut fields, id);
    if version >= 70 {
        put_u64(&mut fields, is_partial as u64);
    }
    put_list(&mut fields, items);
    list(&fields)
}

/// The number of an answer.
pub fn answer_id(payload: &[u8]) -> Result<u64, RlpError> {
    Reader::new(payload).list()?.u64()
}

/// Others send at most this many transactions, headers or blocks in a list. Each takes
/// more memory here than in the message, where an empty one is a single byte.
const MOST_LISTED: usize = 1 << 16;
/// How many transactions a node can tell of at once. Any more are left out, as in geth.
const MOST_ANNOUNCED: usize = 4096;

/// The encoded items of an answer.
pub fn read_answer(payload: &[u8]) -> Result<Vec<Vec<u8>>, RlpError> {
    let mut fields = Reader::new(payload).list()?;
    fields.u64()?;
    read_items(fields.list()?)
}

fn read_items(mut items: Reader) -> Result<Vec<Vec<u8>>, RlpError> {
    let mut out = Vec::new();
    while !items.is_empty() {
        if out.len() >= MOST_LISTED {
            return Err(RlpError::WrongLength);
        }
        out.push(items.raw()?.to_vec());
    }
    Ok(out)
}

// Transactions. In a message one of type 0 is a list, and any other is a string.

pub fn put_transaction(out: &mut Vec<u8>, raw: &[u8]) {
    if !raw.is_empty() && raw[0] >= 0xc0 {
        out.extend_from_slice(raw);
    } else {
        put_bytes(out, raw);
    }
}

fn read_transactions(mut items: Reader) -> Result<Vec<Vec<u8>>, RlpError> {
    let mut out = Vec::new();
    while !items.is_empty() {
        if out.len() >= MOST_LISTED {
            return Err(RlpError::WrongLength);
        }
        out.push(if items.next_is_list() {
            items.raw()?.to_vec()
        } else {
            items.bytes()?.to_vec()
        });
    }
    Ok(out)
}

/// The transactions of a `TRANSACTIONS` message, or in an answer.
pub fn transactions(payload: &[u8], is_answer: bool) -> Result<Vec<Vec<u8>>, RlpError> {
    let mut fields = Reader::new(payload).list()?;
    if is_answer {
        fields.u64()?;
        return read_transactions(fields.list()?);
    }
    read_transactions(fields)
}

/// The type, size and hash of each transaction that a node has.
pub fn announce(transactions: &[(u8, usize, Hash)]) -> Vec<u8> {
    let (mut kinds, mut sizes, mut hashes) = (Vec::new(), Vec::new(), Vec::new());
    for (kind, size, hash) in transactions {
        kinds.push(*kind);
        put_u64(&mut sizes, *size as u64);
        put_bytes(&mut hashes, hash);
    }
    let mut fields = Vec::new();
    put_bytes(&mut fields, &kinds);
    put_list(&mut fields, &sizes);
    put_list(&mut fields, &hashes);
    list(&fields)
}

pub fn read_announcement(payload: &[u8]) -> Result<Vec<(u8, usize, Hash)>, RlpError> {
    let mut fields = Reader::new(payload).list()?;
    let kinds = fields.bytes()?;
    let mut sizes = fields.list()?;
    let mut hashes = fields.list()?;
    let mut out = Vec::new();
    for kind in kinds.iter().take(MOST_ANNOUNCED) {
        out.push((*kind, sizes.u64()? as usize, hashes.hash()?));
    }
    if out.len() == kinds.len() {
        sizes.finish()?;
        hashes.finish()?;
    }
    Ok(out)
}

// The bodies of blocks.

/// The transactions and withdrawals of a body, each encoded as in its block.
pub struct Body {
    pub transactions: Vec<Vec<u8>>,
    pub withdrawals: Option<Vec<Vec<u8>>>,
}

impl Body {
    pub fn decode(raw: &[u8]) -> Result<Body, RlpError> {
        let mut fields = Reader::new(raw).list()?;
        let transactions = read_transactions(fields.list()?)?;
        let ommers = fields.list()?;
        ommers.finish()?;
        let withdrawals = if fields.is_empty() {
            None
        } else {
            Some(read_items(fields.list()?)?)
        };
        fields.finish()?;
        Ok(Body {
            transactions,
            withdrawals,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut items = Vec::new();
        for raw in &self.transactions {
            put_transaction(&mut items, raw);
        }
        let mut fields = Vec::new();
        put_list(&mut fields, &items);
        put_list(&mut fields, &[]);
        if let Some(withdrawals) = &self.withdrawals {
            put_list(&mut fields, &withdrawals.concat());
        }
        list(&fields)
    }
}

/// The address and the key of a node, from a name such as
/// `enode://KEY@ADDRESS:PORT`.
pub fn read_enode(text: &str) -> Option<(PublicKey, &str)> {
    let (key, rest) = text.trim().strip_prefix("enode://")?.split_once('@')?;
    let address = match rest.split_once('?') {
        Some((address, _)) => address,
        None => rest,
    };
    let key = key.as_bytes();
    if key.len() != 128 {
        return None;
    }
    let digit = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    };
    let mut out = [0u8; 64];
    let mut i = 0;
    while i < 64 {
        out[i] = digit(key[2 * i])? << 4 | digit(key[2 * i + 1])?;
        i += 1;
    }
    Some((out, address))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_come_back() {
        let status = Status {
            version: 70,
            network: 705632405,
            first: [1; 32],
            fork: ForkId {
                sum: [0, 1, 2, 3],
                next: 0,
            },
            oldest: 0,
            newest: 300,
            newest_hash: [2; 32],
        };
        assert_eq!(Status::decode(&status.encode()), Ok(status));
        for start in [
            Start::Hash([7; 32]),
            Start::Number(0),
            Start::Number(1 << 40),
        ] {
            let request = HeaderRequest {
                start,
                count: 512,
                skip: 1,
                is_back: true,
            };
            assert_eq!(HeaderRequest::decode(&request.encode(9)), Ok((9, request)));
        }
        let hashes = vec![[1; 32], [2; 32], [3; 32]];
        let (id, found) = read_ask_for(&ask_for(5, &hashes), 2).unwrap();
        assert_eq!((id, found.as_slice()), (5, &hashes[..2]));
        let hello = Hello::decode(&Hello::encode("eth-rattle", 30303, &[4; 64])).unwrap();
        assert_eq!((hello.version(), hello.port), (Some(71), 30303));
        let announced = [(2, 100, [9; 32]), (0, 5, [8; 32])];
        let read = read_announcement(&announce(&announced));
        assert_eq!(read, Ok(announced.to_vec()));
        assert_eq!((read_reason(&reason(4)), read_reason(&[4])), (4, 4));

        let body = Body {
            transactions: vec![vec![0xc1, 5], vec![2, 0xc1, 5]],
            withdrawals: Some(vec![vec![0xc0]]),
        };
        let again = Body::decode(&body.encode()).unwrap();
        assert_eq!(again.transactions, body.transactions);
        assert_eq!(again.withdrawals, body.withdrawals);
    }

    /// A short message can't take much memory.
    #[test]
    fn long_lists_are_refused() {
        let many = vec![0u8; 16_000_000];
        let mut fields = Vec::new();
        put_bytes(&mut fields, &many);
        put_list(&mut fields, &[]);
        put_list(&mut fields, &[]);
        assert!(read_announcement(&list(&fields)).is_err());
        let announced = vec![(2, 100, [9; 32]); MOST_ANNOUNCED + 1];
        let read = read_announcement(&announce(&announced)).unwrap();
        assert_eq!(read[..], announced[..MOST_ANNOUNCED]);

        // Each of these is an empty transaction.
        let many = list(&vec![0x80; MOST_LISTED]);
        assert_eq!(transactions(&many, false).unwrap().len(), MOST_LISTED);
        let many = list(&vec![0x80; MOST_LISTED + 1]);
        assert!(transactions(&many, false).is_err());
        assert!(read_answer(&answer(1, &vec![0xc0; MOST_LISTED + 1])).is_err());
    }

    /// From EIP-2124: mainnet before and after its first two forks, whose numbers
    /// count there like times.
    #[test]
    fn known_fork_ids() {
        let first = [
            0xd4, 0xe5, 0x67, 0x40, 0xf8, 0x76, 0xae, 0xf8, 0xc0, 0x10, 0xb8, 0x6a, 0x40, 0xd5,
            0xf5, 0x67, 0x45, 0xa1, 0x18, 0xd0, 0x90, 0x6a, 0x34, 0xe6, 0x9a, 0xec, 0x8c, 0x0d,
            0xb1, 0xcb, 0x8f, 0xa3,
        ];
        let ids = fork_ids(&first, &[1_150_000, 1_920_000]);
        assert_eq!(
            (ids[0].sum, ids[0].next),
            ([0xfc, 0x64, 0xec, 0x04], 1_150_000)
        );
        assert_eq!(
            (ids[1].sum, ids[1].next),
            ([0x97, 0xc2, 0xc3, 0x4c], 1_920_000)
        );
        assert_eq!((ids[2].sum, ids[2].next), ([0x91, 0xd1, 0xf9, 0x48], 0));
    }

    #[test]
    fn names_of_nodes() {
        let name = format!("enode://{}@10.0.0.1:30303?discport=0", "0f".repeat(64));
        assert_eq!(read_enode(&name), Some(([15; 64], "10.0.0.1:30303")));
        assert_eq!(read_enode("enode://12@10.0.0.1:30303"), None);
    }
}
