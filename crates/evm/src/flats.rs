// Accounts and slots of the flat state (`crates/flat`), which finds each of them with one
// read, where the tries need one for each level.
//
// The tries stay what counts. The flat state only knows some recent states, and whatever it
// doesn't know comes from the tries. If a block isn't valid with it, `chain` runs the block
// again without it.

use std::sync::Arc;

use flat::{Answer, Asker, Change, Flat};
use hashes::keccak256;
use trie::{EMPTY_ROOT, Nodes, TrieError, Walk};
use u256::U256;

use crate::state::{EMPTY_CODE_HASH, Encoded};
use crate::{Address, Hash};

/// How many slots an account can lose at once. With more than that, it is better to make the
/// flat state again.
const MOST_LOST: usize = 1 << 20;

/// In the first byte of an account, besides how long its nonce is.
const HAS_STORAGE: u8 = 16;
const HAS_CODE: u8 = 32;

/// What a block has changed, from the state with one root to that with another.
#[derive(Clone, Debug)]
pub(crate) struct Step {
    pub(crate) before: Hash,
    pub(crate) after: Hash,
    pub(crate) changes: Vec<Change>,
}

/// The nonce, the balance, and the hashes if they aren't those of nothing.
pub(crate) fn encode_account(account: &Encoded) -> Vec<u8> {
    let nonce = account.nonce.to_be_bytes();
    let nonce = &nonce[account.nonce.leading_zeros() as usize / 8..];
    let balance = encode_number(&account.balance);
    let mut out = Vec::with_capacity(2 + nonce.len() + balance.len() + 64);
    out.push(nonce.len() as u8);
    out.extend_from_slice(nonce);
    out.push(balance.len() as u8);
    out.extend_from_slice(&balance);
    if account.storage_root != EMPTY_ROOT {
        out[0] |= HAS_STORAGE;
        out.extend_from_slice(&account.storage_root);
    }
    if account.code_hash != EMPTY_CODE_HASH {
        out[0] |= HAS_CODE;
        out.extend_from_slice(&account.code_hash);
    }
    out
}

fn take<'a>(bytes: &mut &'a [u8], count: usize) -> Option<&'a [u8]> {
    let (first, rest) = bytes.split_at_checked(count)?;
    *bytes = rest;
    Some(first)
}

fn take_hash(bytes: &mut &[u8]) -> Option<Hash> {
    let mut hash = [0; 32];
    hash.copy_from_slice(take(bytes, 32)?);
    Some(hash)
}

fn decode_account(mut bytes: &[u8]) -> Option<Encoded> {
    let first = take(&mut bytes, 1)?[0];
    let mut nonce = 0;
    for byte in take(&mut bytes, first as usize % 16)? {
        nonce = nonce << 8 | *byte as u64;
    }
    let size = take(&mut bytes, 1)?[0] as usize;
    let balance = decode_number(take(&mut bytes, size)?)?;
    let mut account = Encoded {
        nonce,
        balance,
        ..Encoded::new()
    };
    if first & HAS_STORAGE != 0 {
        account.storage_root = take_hash(&mut bytes)?;
    }
    if first & HAS_CODE != 0 {
        account.code_hash = take_hash(&mut bytes)?;
    }
    if bytes.is_empty() {
        Some(account)
    } else {
        None
    }
}

/// The bytes without zeros before them.
fn encode_number(number: &U256) -> Vec<u8> {
    let bytes = number.to_be_bytes();
    let mut start = 0;
    while start < 32 && bytes[start] == 0 {
        start += 1;
    }
    bytes[start..].to_vec()
}

fn decode_number(bytes: &[u8]) -> Option<U256> {
    if bytes.len() > 32 {
        return None;
    }
    Some(U256::from_be_slice(bytes))
}

/// What a slot has in the flat state: nothing if it is zero.
pub(crate) fn encode_slot(value: &U256) -> Option<Vec<u8>> {
    if value.is_zero() {
        None
    } else {
        Some(encode_number(value))
    }
}

/// The exact same conversions as when filling a flat state from the tries.
pub fn flat_account(raw: &[u8]) -> Result<(Vec<u8>, Hash), TrieError> {
    let account = crate::state::decode_account(raw)?;
    Ok((encode_account(&account), account.storage_root))
}

pub fn flat_slot(raw: &[u8]) -> Result<Vec<u8>, TrieError> {
    encode_slot(&crate::state::decode_slot(raw)?).ok_or(TrieError::Node)
}

/// An account in the state with this root, unless only the tries can say what it has.
pub(crate) fn find_account(
    nodes: &mut Nodes,
    root: &Hash,
    address: &Hash,
) -> Option<Option<Encoded>> {
    let asker = nodes.asker()?;
    let key = asker.flat().account(address);
    match asker.get(root, &key) {
        Answer::Value(bytes) => decode_account(&bytes).map(Some),
        Answer::Absent => Some(None),
        Answer::Unknown => None,
    }
}

/// The same for a slot of an account.
pub(crate) fn find_slot(
    nodes: &mut Nodes,
    root: &Hash,
    address: &Address,
    slot: &Hash,
) -> Option<U256> {
    let asker = nodes.asker()?;
    let key = asker.flat().slot(&keccak256(address), slot);
    match asker.get(root, &key) {
        Answer::Value(bytes) => decode_number(&bytes),
        Answer::Absent => Some(u256::ZERO),
        Answer::Unknown => None,
    }
}

/// Adds that all slots of an account are gone, whose storage had this root.
pub(crate) fn lose_storage(
    flat: &Flat,
    nodes: &Nodes,
    address: &Address,
    root: &Hash,
    changes: &mut Vec<Change>,
) -> Result<(), TrieError> {
    let address = keccak256(address);
    let mut walk = Walk::new(root, &[0; 32]);
    let mut count = 0;
    while let Some((key, _)) = walk.next(nodes)? {
        count += 1;
        if count > MOST_LOST {
            flat.turn_off("an account with a very large storage has gone");
            return Ok(());
        }
        let mut slot = [0; 32];
        slot.copy_from_slice(&key);
        changes.push(Change {
            key: flat.slot(&address, &slot),
            value: None,
        });
    }
    Ok(())
}

/// The flat state that some nodes use.
pub(crate) fn flat_of(nodes: &Nodes) -> Option<Arc<Flat>> {
    nodes.flat().filter(|flat| !flat.is_off()).cloned()
}

/// Lets nodes ask a flat state, or stops that.
pub(crate) fn use_flat(nodes: &mut Nodes, flat: Option<Arc<Flat>>) {
    nodes.set_flat(flat.map(Asker::new));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accounts_come_back() {
        let mut account = Encoded::new();
        let mut size = 0;
        for i in 0..200u32 {
            assert_eq!(
                decode_account(&encode_account(&account)),
                Some(account.clone())
            );
            size = std::cmp::max(size, encode_account(&account).len());
            account.nonce = u64::MAX >> (i % 65).min(63);
            account.balance = U256::from_be_slice(&[0xff; 32][..i as usize % 33]);
            account.storage_root = if i % 2 == 0 { EMPTY_ROOT } else { [7; 32] };
            account.code_hash = if i % 3 == 0 { EMPTY_CODE_HASH } else { [9; 32] };
        }
        assert!(size == 106);
        let whole = encode_account(&account);
        for end in 0..whole.len() {
            assert_eq!(decode_account(&whole[..end]), None);
        }
    }
}
