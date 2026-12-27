// The messages of `snap` in the versions 1 and 2, by which nodes get parts of a state
// from each other. Version 2 (EIP-8189) has the access lists of blocks in the place of
// the tries' nodes.

use rlp::{Reader, RlpError, put_bytes, put_list, put_u64};

use crate::eth::{MOST_LISTED, ask_for, list};

type Hash = [u8; 32];

/// Where the numbers of `snap` start in this program. On a connection they come after
/// those of `eth`, see `Agreed`.
pub(crate) const SNAP: u64 = 0x100;
pub const GET_ACCOUNTS: u64 = SNAP;
pub const ACCOUNTS: u64 = SNAP + 1;
pub const GET_SLOTS: u64 = SNAP + 2;
pub const SLOTS: u64 = SNAP + 3;
pub const GET_CODES: u64 = SNAP + 4;
pub const CODES: u64 = SNAP + 5;
pub const GET_NODES: u64 = SNAP + 6;
pub const NODES: u64 = SNAP + 7;
pub const GET_LISTS: u64 = SNAP + 8;
pub const LISTS: u64 = SNAP + 9;

/// The versions that a node without any need for a state speaks. The others still need
/// the tries' nodes, and so version 1.
pub const VERSIONS: [u64; 2] = [1, 2];
pub const VERSIONS_TO_SYNC: [u64; 1] = [1];

/// How many numbers a version has.
pub(crate) fn size_of(version: u64) -> u64 {
    if version >= 2 { 10 } else { 8 }
}

/// Whether a version has a message.
pub(crate) fn has(version: u64, kind: u64) -> bool {
    match kind {
        GET_NODES | NODES => version == 1,
        GET_LISTS | LISTS => version >= 2,
        _ => kind >= SNAP && kind < GET_NODES,
    }
}

/// Entries of a trie: keys, which are hashes, and values.
pub type Entries = Vec<(Hash, Vec<u8>)>;

/// Which accounts somebody wants: those from `start` up to the first one that isn't
/// before `end`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AccountRequest {
    /// Of the state.
    pub root: Hash,
    pub start: Hash,
    pub end: Hash,
    /// About how many bytes the answer may have.
    pub most: u64,
}

impl AccountRequest {
    pub fn encode(&self, id: u64) -> Vec<u8> {
        let mut fields = Vec::new();
        put_u64(&mut fields, id);
        put_bytes(&mut fields, &self.root);
        put_bytes(&mut fields, &self.start);
        put_bytes(&mut fields, &self.end);
        put_u64(&mut fields, self.most);
        list(&fields)
    }

    pub fn decode(payload: &[u8]) -> Result<(u64, AccountRequest), RlpError> {
        let mut fields = Reader::new(payload).list()?;
        let id = fields.u64()?;
        let request = AccountRequest {
            root: fields.hash()?,
            start: fields.hash()?,
            end: fields.hash()?,
            most: fields.u64()?,
        };
        Ok((id, request))
    }
}

/// Whose slots somebody wants. The start and the end are for the first account.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SlotRequest {
    pub root: Hash,
    pub accounts: Vec<Hash>,
    pub start: Hash,
    pub end: Hash,
    pub most: u64,
}

impl SlotRequest {
    pub fn encode(&self, id: u64) -> Vec<u8> {
        let mut accounts = Vec::with_capacity(33 * self.accounts.len());
        for account in &self.accounts {
            put_bytes(&mut accounts, account);
        }
        let mut fields = Vec::new();
        put_u64(&mut fields, id);
        put_bytes(&mut fields, &self.root);
        put_list(&mut fields, &accounts);
        put_bytes(&mut fields, &self.start);
        put_bytes(&mut fields, &self.end);
        put_u64(&mut fields, self.most);
        list(&fields)
    }

    /// Takes the first `most` accounts.
    pub fn decode(payload: &[u8], most: usize) -> Result<(u64, SlotRequest), RlpError> {
        let mut fields = Reader::new(payload).list()?;
        let id = fields.u64()?;
        let root = fields.hash()?;
        let accounts = read_hashes(fields.list()?, most)?;
        let request = SlotRequest {
            root,
            accounts,
            start: bound(fields.bytes()?, 0)?,
            end: bound(fields.bytes()?, 0xff)?,
            most: fields.u64()?,
        };
        Ok((id, request))
    }
}

/// An end of a range of slots. It can be left out, and then nothing limits the range.
fn bound(bytes: &[u8], default: u8) -> Result<Hash, RlpError> {
    if bytes.is_empty() {
        return Ok([default; 32]);
    }
    bytes.try_into().map_err(|_| RlpError::WrongLength)
}

fn read_hashes(mut items: Reader, most: usize) -> Result<Vec<Hash>, RlpError> {
    let mut out = Vec::new();
    while !items.is_empty() && out.len() < most {
        out.push(items.hash()?);
    }
    Ok(out)
}

/// A request for codes or access lists by hashes, which says how many bytes the answer
/// may have.
pub fn ask_by_hash(id: u64, hashes: &[Hash], most: u64) -> Vec<u8> {
    // The same as in `eth`, with one more field at the end.
    let whole = ask_for(id, hashes);
    let mut fields = match Reader::new(&whole).list() {
        Ok(reader) => reader.rest().to_vec(),
        Err(_) => Vec::new(),
    };
    put_u64(&mut fields, most);
    list(&fields)
}

/// The number of such a request, the first `most` hashes, and the bytes.
pub fn read_by_hash(payload: &[u8], most: usize) -> Result<(u64, Vec<Hash>, u64), RlpError> {
    let mut fields = Reader::new(payload).list()?;
    let id = fields.u64()?;
    let hashes = read_hashes(fields.list()?, most)?;
    Ok((id, hashes, fields.u64()?))
}

/// Which nodes of tries somebody wants. Each group has the packed way to one node in
/// the trie of the accounts, or the hash of an account and ways in its storage.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct NodeRequest {
    pub root: Hash,
    pub groups: Vec<Vec<Vec<u8>>>,
    pub most: u64,
}

impl NodeRequest {
    pub fn encode(&self, id: u64) -> Vec<u8> {
        let mut groups = Vec::new();
        for group in &self.groups {
            let mut ways = Vec::new();
            for way in group {
                put_bytes(&mut ways, way);
            }
            put_list(&mut groups, &ways);
        }
        let mut fields = Vec::new();
        put_u64(&mut fields, id);
        put_bytes(&mut fields, &self.root);
        put_list(&mut fields, &groups);
        put_u64(&mut fields, self.most);
        list(&fields)
    }

    /// Takes up to `most` ways. A group with none is wrong.
    pub fn decode(payload: &[u8], most: usize) -> Result<(u64, NodeRequest), RlpError> {
        let mut fields = Reader::new(payload).list()?;
        let id = fields.u64()?;
        let root = fields.hash()?;
        let mut items = fields.list()?;
        let mut groups = Vec::new();
        let mut count = 0;
        while !items.is_empty() && count < most {
            let mut ways = items.list()?;
            let mut group = vec![ways.bytes()?.to_vec()];
            while !ways.is_empty() && count + group.len() <= most {
                group.push(ways.bytes()?.to_vec());
            }
            count += group.len();
            groups.push(group);
        }
        let most = fields.u64()?;
        Ok((id, NodeRequest { root, groups, most }))
    }
}

// Answers. Those with codes and nodes are lists of strings, and those with access lists
// are the same as in `eth`. None has more than `MOST_LISTED` parts of a kind, as each takes
// more memory here than in the message.

fn check_count(count: usize) -> Result<(), RlpError> {
    if count >= MOST_LISTED {
        return Err(RlpError::WrongLength);
    }
    Ok(())
}

fn put_strings(out: &mut Vec<u8>, strings: &[Vec<u8>]) {
    let mut items = Vec::new();
    for string in strings {
        put_bytes(&mut items, string);
    }
    put_list(out, &items);
}

fn read_strings(mut items: Reader) -> Result<Vec<Vec<u8>>, RlpError> {
    let mut out = Vec::new();
    while !items.is_empty() {
        check_count(out.len())?;
        out.push(items.bytes()?.to_vec());
    }
    Ok(out)
}

pub fn answer_strings(id: u64, strings: &[Vec<u8>]) -> Vec<u8> {
    let mut fields = Vec::new();
    put_u64(&mut fields, id);
    put_strings(&mut fields, strings);
    list(&fields)
}

pub fn read_answer_strings(payload: &[u8]) -> Result<Vec<Vec<u8>>, RlpError> {
    let mut fields = Reader::new(payload).list()?;
    fields.u64()?;
    read_strings(fields.list()?)
}

/// The body of an account is a list itself here.
pub fn answer_accounts(id: u64, accounts: &Entries, proof: &[Vec<u8>]) -> Vec<u8> {
    let mut items = Vec::new();
    for (hash, body) in accounts {
        let mut fields = Vec::new();
        put_bytes(&mut fields, hash);
        fields.extend_from_slice(body);
        put_list(&mut items, &fields);
    }
    let mut fields = Vec::new();
    put_u64(&mut fields, id);
    put_list(&mut fields, &items);
    put_strings(&mut fields, proof);
    list(&fields)
}

pub fn read_accounts(payload: &[u8]) -> Result<(Entries, Vec<Vec<u8>>), RlpError> {
    let mut fields = Reader::new(payload).list()?;
    fields.u64()?;
    let mut items = fields.list()?;
    let mut accounts = Vec::new();
    while !items.is_empty() {
        check_count(accounts.len())?;
        let mut one = items.list()?;
        accounts.push((one.hash()?, one.raw()?.to_vec()));
    }
    Ok((accounts, read_strings(fields.list()?)?))
}

/// The slots of one account after another. Their values are strings here, each with the
/// encoding that is in the trie.
pub fn answer_slots(id: u64, all: &[Entries], proof: &[Vec<u8>]) -> Vec<u8> {
    let mut items = Vec::new();
    for slots in all {
        let mut inner = Vec::new();
        for (hash, value) in slots {
            let mut fields = Vec::new();
            put_bytes(&mut fields, hash);
            put_bytes(&mut fields, value);
            put_list(&mut inner, &fields);
        }
        put_list(&mut items, &inner);
    }
    let mut fields = Vec::new();
    put_u64(&mut fields, id);
    put_list(&mut fields, &items);
    put_strings(&mut fields, proof);
    list(&fields)
}

pub fn read_slots(payload: &[u8]) -> Result<(Vec<Entries>, Vec<Vec<u8>>), RlpError> {
    let mut fields = Reader::new(payload).list()?;
    fields.u64()?;
    let mut items = fields.list()?;
    let mut all = Vec::new();
    let mut count = 0;
    while !items.is_empty() {
        check_count(all.len())?;
        let mut inner = items.list()?;
        let mut slots = Vec::new();
        while !inner.is_empty() {
            check_count(count)?;
            count += 1;
            let mut one = inner.list()?;
            slots.push((one.hash()?, one.bytes()?.to_vec()));
        }
        all.push(slots);
    }
    Ok((all, read_strings(fields.list()?)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_come_back() {
        let accounts = AccountRequest {
            root: [1; 32],
            start: [0; 32],
            end: [0xff; 32],
            most: 500_000,
        };
        let read = AccountRequest::decode(&accounts.encode(7));
        assert_eq!(read, Ok((7, accounts)));
        let mut slots = SlotRequest {
            root: [1; 32],
            accounts: vec![[2; 32], [3; 32], [4; 32]],
            start: [5; 32],
            end: [6; 32],
            most: 1,
        };
        let read = SlotRequest::decode(&slots.encode(8), 9);
        assert_eq!(read, Ok((8, slots.clone())));
        slots.accounts.pop();
        let read = SlotRequest::decode(&slots.encode(8), 2);
        assert_eq!(read, Ok((8, slots)));
        let read = read_by_hash(&ask_by_hash(9, &[[1; 32], [2; 32]], 77), 1);
        assert_eq!(read, Ok((9, vec![[1; 32]], 77)));

        let mut nodes = NodeRequest {
            root: [1; 32],
            groups: vec![vec![vec![0]], vec![vec![9; 32], vec![0], vec![0x11]]],
            most: 5,
        };
        let read = NodeRequest::decode(&nodes.encode(3), 4);
        assert_eq!(read, Ok((3, nodes.clone())));
        // Only the first ones, if there are too many.
        let (_, read) = NodeRequest::decode(&nodes.encode(3), 1).unwrap();
        assert_eq!(read.groups, nodes.groups[..1]);
        nodes.groups.insert(1, Vec::new());
        assert!(NodeRequest::decode(&nodes.encode(3), 4).is_err());

        let entries = vec![([1; 32], vec![0xc2, 1, 2]), ([2; 32], vec![0xc0])];
        let proof = vec![vec![7; 40], vec![8]];
        let read = read_accounts(&answer_accounts(1, &entries, &proof));
        assert_eq!(read, Ok((entries.clone(), proof.clone())));
        let all = vec![entries, Vec::new(), vec![([3; 32], vec![5])]];
        let read = read_slots(&answer_slots(1, &all, &proof));
        assert_eq!(read, Ok((all, proof.clone())));
        assert_eq!(read_answer_strings(&answer_strings(4, &proof)), Ok(proof));
    }

    /// A small message can't fill the memory with a lot of nothing.
    #[test]
    fn few_parts_in_an_answer() {
        let answer = |parts: &[u8], proof: &[u8]| {
            let mut fields = Vec::new();
            put_u64(&mut fields, 1);
            put_list(&mut fields, parts);
            put_list(&mut fields, proof);
            list(&fields)
        };
        for (count, is_right) in [(MOST_LISTED, true), (MOST_LISTED + 1, false)] {
            let strings = vec![0x80; count];
            let lists = vec![0xc0; count];
            assert_eq!(
                read_answer_strings(&answer(&strings, &[])).is_ok(),
                is_right
            );
            assert_eq!(read_slots(&answer(&lists, &[])).is_ok(), is_right);
            assert_eq!(read_slots(&answer(&[], &strings)).is_ok(), is_right);
            assert_eq!(read_accounts(&answer(&[], &strings)).is_ok(), is_right);
            let mut slot = Vec::new();
            put_bytes(&mut slot, &[1; 32]);
            slot.push(5);
            let mut one = Vec::new();
            put_list(&mut one, &slot);
            let mut slots = Vec::new();
            put_list(&mut slots, &one.repeat(count));
            assert_eq!(read_slots(&answer(&slots, &[])).is_ok(), is_right);
            assert_eq!(
                read_accounts(&answer(&one.repeat(count), &[])).is_ok(),
                is_right
            );
        }
    }

    /// Others leave out the ends of a range of slots if they want all.
    #[test]
    fn slots_without_ends() {
        let mut fields = Vec::new();
        put_u64(&mut fields, 5);
        put_bytes(&mut fields, &[1; 32]);
        put_list(&mut fields, &[]);
        put_bytes(&mut fields, &[]);
        put_bytes(&mut fields, &[]);
        put_u64(&mut fields, 9);
        let (_, read) = SlotRequest::decode(&list(&fields), 9).unwrap();
        assert_eq!((read.start, read.end), ([0; 32], [0xff; 32]));
    }
}
