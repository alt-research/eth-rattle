// A block with its witness in one message, and what somebody who can't run it wants to know
// about it. This is what the execution specs call a stateless guest: a program that can run
// inside of a proof (EIP-8025), so that others only have to check the proof.
//
// The messages are in SSZ, the encoding of the consensus layer. A field has a fixed size, or
// else its place is in front and its bytes are at the end.

use chain::{Config, Head, Header, NO_OMMERS, encode_block, execute_block, requests_hash};
use evm::{Fork, Hash};
use hashes::{keccak256, sha256};
use trie::ordered_root;
use u256::U256;

use crate::{check_blobs, check_hash, encode_withdrawal};

/// The only version of the message: the first one for Amsterdam.
const SCHEMA: u16 = 0x1501;

/// The sizes of the fields, with zero for those that have no fixed one.
const INPUT: [usize; 3] = [0, 0, 8];
const REQUEST: [usize; 4] = [0, 0, 32, 0];
const PAYLOAD: [usize; 19] = [
    32, 20, 32, 32, 256, 32, 8, 8, 8, 8, 0, 32, 32, 0, 0, 8, 8, 0, 8,
];
const WITNESS: [usize; 3] = [0, 0, 0];
const WITHDRAWAL: [usize; 4] = [8, 8, 20, 8];
/// The fields of each kind of request to the consensus layer, in the order of their types.
const REQUESTS: [&[usize]; 5] = [
    &[48, 32, 8, 96, 8],
    &[20, 48, 8],
    &[20, 48, 48],
    &[48, 32, 8, 96],
    &[20, 48],
];

const MOST_EXTRA: usize = 32;
const MOST_BLOBS: usize = 4096;
const MOST_HEADERS: usize = 256;
const MOST_CODE: usize = 1 << 16;
/// The most bytes in a header, and in a node of a trie.
const MOST_PIECE: usize = 1024;

// Reading.

fn place(bytes: &[u8], at: usize) -> Option<usize> {
    let raw: [u8; 4] = bytes.get(at..at + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(raw) as usize)
}

/// Cuts what several fields have into the fields. Nothing may be left over.
fn split<'a>(bytes: &'a [u8], sizes: &[usize]) -> Option<Vec<&'a [u8]>> {
    let mut start = 0;
    for size in sizes {
        start += if *size == 0 { 4 } else { *size };
    }
    let mut ends = Vec::new();
    let mut at = 0;
    for size in sizes {
        if *size == 0 {
            ends.push(place(bytes, at)?);
        }
        at += if *size == 0 { 4 } else { *size };
    }
    ends.push(bytes.len());
    if ends[0] != start {
        return None;
    }
    let mut out = Vec::with_capacity(sizes.len());
    let (mut at, mut i) = (0, 0);
    for size in sizes {
        if *size == 0 {
            out.push(bytes.get(ends[i]..ends[i + 1])?);
            i += 1;
            at += 4;
        } else {
            out.push(bytes.get(at..at + size)?);
            at += size;
        }
    }
    Some(out)
}

/// The items of a list, each of up to `most` bytes.
fn split_list(bytes: &[u8], most: usize) -> Option<Vec<&[u8]>> {
    let mut out = Vec::new();
    if bytes.is_empty() {
        return Some(out);
    }
    let mut start = place(bytes, 0)?;
    if start == 0 || start % 4 != 0 {
        return None;
    }
    let count = start / 4;
    for i in 1..=count {
        let end = if i < count {
            place(bytes, 4 * i)?
        } else {
            bytes.len()
        };
        let item = bytes.get(start..end)?;
        if item.len() > most {
            return None;
        }
        out.push(item);
        start = end;
    }
    Some(out)
}

fn small(bytes: &[u8]) -> u64 {
    let mut out = 0;
    for byte in bytes.iter().rev() {
        out = out << 8 | *byte as u64;
    }
    out
}

/// What has been checked to be 32 bytes long.
fn hash(bytes: &[u8]) -> Hash {
    let mut out = [0; 32];
    out.copy_from_slice(bytes);
    out
}

fn owned(items: &[&[u8]]) -> Vec<Vec<u8>> {
    items.iter().map(|item| item.to_vec()).collect()
}

// The roots of SSZ's trees.

fn pair(left: &Hash, right: &Hash) -> Hash {
    let mut both = [0; 64];
    both[..32].copy_from_slice(left);
    both[32..].copy_from_slice(right);
    sha256(&both)
}

/// The root of a tree with room for `room` leaves, a power of two. Those that are missing
/// are zero.
fn tree(leaves: &[Hash], room: usize) -> Hash {
    let mut level = leaves.to_vec();
    let (mut room, mut empty) = (room, [0; 32]);
    while room > 1 {
        let mut next = Vec::with_capacity(level.len() / 2 + 1);
        for both in level.chunks(2) {
            next.push(pair(&both[0], both.get(1).unwrap_or(&empty)));
        }
        level = next;
        empty = pair(&empty, &empty);
        room /= 2;
    }
    level.first().copied().unwrap_or(empty)
}

/// The root for any number of leaves: trees with 1, 4, 16 of them and so on (EIP-7916).
fn growing_tree(leaves: &[Hash]) -> Hash {
    let mut trees = Vec::new();
    let (mut rest, mut room) = (leaves, 1);
    while !rest.is_empty() {
        let (some, others) = rest.split_at(std::cmp::min(room, rest.len()));
        trees.push(tree(some, room));
        rest = others;
        room *= 4;
    }
    let mut out = [0; 32];
    for root in trees.iter().rev() {
        out = pair(root, &out);
    }
    out
}

fn number(value: u64) -> Hash {
    let mut out = [0; 32];
    out[..8].copy_from_slice(&value.to_le_bytes());
    out
}

fn chunks(bytes: &[u8]) -> Vec<Hash> {
    let mut out = Vec::with_capacity(bytes.len() / 32 + 1);
    for part in bytes.chunks(32) {
        let mut chunk = [0; 32];
        chunk[..part.len()].copy_from_slice(part);
        out.push(chunk);
    }
    out
}

/// A field of fixed size.
fn fixed(bytes: &[u8]) -> Hash {
    let chunks = chunks(bytes);
    tree(&chunks, chunks.len().next_power_of_two())
}

/// Bytes with no limit.
fn text(bytes: &[u8]) -> Hash {
    pair(&growing_tree(&chunks(bytes)), &number(bytes.len() as u64))
}

/// A list with no limit of items that have these fields.
fn list(bytes: &[u8], sizes: &[usize]) -> Option<Hash> {
    let size: usize = sizes.iter().sum();
    if bytes.len() % size != 0 {
        return None;
    }
    let mut roots = Vec::new();
    for item in bytes.chunks(size) {
        let fields: Vec<Hash> = split_fixed(item, sizes).iter().map(|f| fixed(f)).collect();
        roots.push(tree(&fields, fields.len().next_power_of_two()));
    }
    let count = number(roots.len() as u64);
    Some(pair(&growing_tree(&roots), &count))
}

/// Cuts an item whose size has been checked.
fn split_fixed<'a>(item: &'a [u8], sizes: &[usize]) -> Vec<&'a [u8]> {
    let mut out = Vec::with_capacity(sizes.len());
    let mut at = 0;
    for size in sizes {
        out.push(&item[at..at + size]);
        at += size;
    }
    out
}

/// Several fields, to which others may be added one day (EIP-7495).
fn record(fields: &[Hash]) -> Hash {
    pair(&growing_tree(fields), &number((1 << fields.len()) - 1))
}

// The message.

struct Input<'a> {
    payload: Vec<&'a [u8]>,
    transactions: Vec<&'a [u8]>,
    blobs: Vec<Hash>,
    parent_beacon_root: Hash,
    requests: Vec<&'a [u8]>,
    nodes: Vec<&'a [u8]>,
    codes: Vec<&'a [u8]>,
    headers: Vec<&'a [u8]>,
    chain_id: u64,
    /// The root of all but the witness.
    root: Hash,
}

impl<'a> Input<'a> {
    fn read(bytes: &'a [u8]) -> Option<Input<'a>> {
        if bytes.get(..2)? != SCHEMA.to_be_bytes() {
            return None;
        }
        let input = split(&bytes[2..], &INPUT)?;
        let request = split(input[0], &REQUEST)?;
        let payload = split(request[0], &PAYLOAD)?;
        let requests = split(request[3], &[0; 5])?;
        let witness = split(input[1], &WITNESS)?;

        let transactions = split_list(payload[13], usize::MAX)?;
        let mut roots = Vec::with_capacity(transactions.len());
        for transaction in &transactions {
            roots.push(text(transaction));
        }
        let count = number(roots.len() as u64);
        let transactions_root = pair(&growing_tree(&roots), &count);
        if payload[10].len() > MOST_EXTRA {
            return None;
        }
        let extra = pair(
            &tree(&chunks(payload[10]), 1),
            &number(payload[10].len() as u64),
        );
        let mut fields = Vec::with_capacity(PAYLOAD.len());
        for (i, field) in payload.iter().enumerate() {
            fields.push(match i {
                10 => extra,
                13 => transactions_root,
                14 => list(field, &WITHDRAWAL)?,
                17 => text(field),
                _ => fixed(field),
            });
        }
        let payload_root = record(&fields);

        if request[1].len() % 32 != 0 || request[1].len() > 32 * MOST_BLOBS {
            return None;
        }
        let blobs = chunks(request[1]);
        let blobs_root = pair(&tree(&blobs, MOST_BLOBS), &number(blobs.len() as u64));
        let mut fields = Vec::with_capacity(REQUESTS.len());
        for (one, sizes) in requests.iter().zip(REQUESTS) {
            fields.push(list(one, sizes)?);
        }
        let requests_root = record(&fields);

        let headers = split_list(witness[2], MOST_PIECE)?;
        if headers.len() > MOST_HEADERS {
            return None;
        }
        Some(Input {
            payload,
            transactions,
            blobs,
            parent_beacon_root: hash(request[2]),
            requests,
            nodes: split_list(witness[0], MOST_PIECE)?,
            codes: split_list(witness[1], MOST_CODE)?,
            headers,
            chain_id: small(input[2]),
            root: record(&[payload_root, blobs_root, hash(request[2]), requests_root]),
        })
    }

    /// The encoded block, if the parts fit each other.
    fn block(&self, config: &Config) -> Option<Vec<u8>> {
        let payload = &self.payload;
        let transactions = owned(&self.transactions);
        let mut withdrawals = Vec::new();
        for item in payload[14].chunks(44) {
            let fields = split_fixed(item, &WITHDRAWAL);
            let (index, validator) = (small(fields[0]), small(fields[1]));
            withdrawals.push(encode_withdrawal(
                index,
                validator,
                fields[2],
                small(fields[3]),
            ));
        }
        let mut requests = Vec::new();
        for (kind, data) in self.requests.iter().enumerate() {
            if !data.is_empty() {
                let mut request = vec![kind as u8];
                request.extend_from_slice(data);
                requests.push(request);
            }
        }
        let mut base_fee = hash(payload[11]);
        base_fee.reverse();
        let mut coinbase = [0; 20];
        coinbase.copy_from_slice(payload[1]);
        let header = Header {
            hash: hash(payload[12]),
            parent_hash: hash(payload[0]),
            ommers_hash: NO_OMMERS,
            coinbase,
            state_root: hash(payload[2]),
            transactions_root: ordered_root(&transactions),
            receipts_root: hash(payload[3]),
            logs_bloom: payload[4].to_vec(),
            difficulty: u256::ZERO,
            number: small(payload[6]),
            gas_limit: small(payload[7]),
            gas_used: small(payload[8]),
            timestamp: small(payload[9]),
            extra_data: payload[10].to_vec(),
            prev_randao: hash(payload[5]),
            nonce: vec![0; 8],
            base_fee: U256::from_be_slice(&base_fee),
            withdrawals_root: ordered_root(&withdrawals),
            blob_gas_used: small(payload[15]),
            excess_blob_gas: small(payload[16]),
            parent_beacon_root: self.parent_beacon_root,
            requests_hash: requests_hash(&requests),
            access_list_hash: keccak256(payload[17]),
            slot_number: small(payload[18]),
            combined_proof_hash: [0; 32],
            left_out_hash: [0; 32],
        };
        let fork = config.rules_at(header.timestamp)?.fork;
        if fork != Fork::Amsterdam {
            return None;
        }
        let encoded = check_hash(&header, fork).ok()?;
        check_blobs(fork, &self.transactions, &self.blobs).ok()?;
        Some(encode_block(
            &encoded,
            &self.transactions,
            Some(&withdrawals),
        ))
    }

    fn is_valid(&self, config: &Config) -> bool {
        let block = match self.block(config) {
            Some(block) => block,
            None => return false,
        };
        let mut headers = Vec::with_capacity(self.headers.len());
        for raw in &self.headers {
            match Header::decode(raw, config) {
                Ok((header, _)) => headers.push(header),
                Err(_) => return false,
            }
        }
        match Head::from_witness(headers, owned(&self.nodes), owned(&self.codes)) {
            Some(parent) => execute_block(config, &parent, &block).is_ok(),
            None => false,
        }
    }
}

/// Checks the block in a message by its witness, on the chain that `config_of` gives for an
/// id. The answer, again in SSZ, has the root of the message without its witness, whether
/// the block is valid, the id, and the version. If nobody can read the message, or it is
/// about an unknown chain, all of these are zero.
pub fn run_guest(config_of: impl Fn(u64) -> Option<Config>, message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(43);
    if let Some(input) = Input::read(message) {
        if let Some(config) = config_of(input.chain_id) {
            out.extend_from_slice(&input.root);
            out.push(input.is_valid(&config) as u8);
            out.extend_from_slice(&input.chain_id.to_le_bytes());
            out.extend_from_slice(&SCHEMA.to_le_bytes());
            return out;
        }
    }
    out.resize(43, 0);
    out
}
