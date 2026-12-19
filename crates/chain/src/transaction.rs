// Signed transactions, as they are in a block.

use curves::{is_low_s, recover};
use evm::{Address, Hash};
use hashes::keccak256;
use rlp::{Reader, put_bytes, put_list, put_u64, put_u256};
use u256::U256;

use crate::error::TransactionError;

/// An address that a transaction says it will use, with some of its slots.
#[derive(Clone, Debug)]
pub struct Access {
    pub address: Address,
    pub slots: Vec<U256>,
}

/// An account's agreement to run another one's code, from EIP-7702.
#[derive(Clone, Debug)]
pub struct Authorization {
    pub chain_id: U256,
    pub address: Address,
    pub nonce: u64,
    pub y_parity: u8,
    pub r: U256,
    pub s: U256,
}

impl Authorization {
    /// The account that has signed this, if the signature is valid.
    pub fn signer(&self) -> Option<Address> {
        if self.y_parity > 1 {
            return None;
        }
        let mut payload = Vec::new();
        put_u256(&mut payload, &self.chain_id);
        put_bytes(&mut payload, &self.address);
        put_u64(&mut payload, self.nonce);
        let mut message = vec![0x05];
        put_list(&mut message, &payload);
        signer(&keccak256(&message), self.y_parity == 1, &self.r, &self.s)
    }
}

/// Any type of transaction. The fields that its type doesn't have are empty
/// or zero.
#[derive(Clone, Debug)]
pub struct Transaction {
    /// From 0 to 4.
    pub kind: u8,
    /// A transaction of type 0 may have none.
    pub chain_id: Option<u64>,
    pub nonce: u64,
    /// For types 0 and 1, this and `max_fee` are both the gas price.
    pub max_priority_fee: U256,
    pub max_fee: U256,
    pub gas: u64,
    /// Nothing, for a new contract.
    pub to: Option<Address>,
    pub value: U256,
    pub data: Vec<u8>,
    pub access_list: Vec<Access>,
    pub max_blob_fee: U256,
    pub blob_hashes: Vec<Hash>,
    pub authorizations: Vec<Authorization>,
    /// The account that has signed this.
    pub sender: Address,
}

/// The address of the key whose signature this is.
fn signer(hash: &Hash, is_odd: bool, r: &U256, s: &U256) -> Option<Address> {
    let s = s.to_be_bytes();
    if !is_low_s(&s) {
        return None;
    }
    let key = recover(hash, &r.to_be_bytes(), &s, is_odd)?;
    let mut address = [0u8; 20];
    address.copy_from_slice(&keccak256(&key)[12..]);
    Some(address)
}

impl Transaction {
    /// Reads a transaction, and finds who has signed it.
    pub fn decode(bytes: &[u8]) -> Result<Transaction, TransactionError> {
        if bytes.is_empty() {
            return Err(TransactionError::Type);
        }
        match bytes[0] {
            0xc0..=0xff => decode_legacy(bytes),
            1..=4 => decode_typed(bytes[0], &bytes[1..]),
            _ => Err(TransactionError::Type),
        }
    }
}

fn decode_legacy(bytes: &[u8]) -> Result<Transaction, TransactionError> {
    let mut reader = Reader::of_list(bytes)?;
    let start = reader.rest();
    let nonce = reader.u64()?;
    let gas_price = reader.u256()?;
    let gas = reader.u64()?;
    let to = reader.optional_address()?;
    let value = reader.u256()?;
    let data = reader.bytes()?.to_vec();
    let mut signed = start[..start.len() - reader.rest().len()].to_vec();
    let v = reader.u256()?;
    let r = reader.u256()?;
    let s = reader.u256()?;
    reader.finish()?;

    let v = v.to_u64().ok_or(TransactionError::ChainId)?;
    let (chain_id, is_odd) = if v == 27 || v == 28 {
        (None, v == 28)
    } else if v >= 35 {
        // EIP-155 puts the chain in the signature.
        let chain_id = (v - 35) / 2;
        put_u64(&mut signed, chain_id);
        put_u64(&mut signed, 0);
        put_u64(&mut signed, 0);
        (Some(chain_id), (v - 35) % 2 == 1)
    } else {
        return Err(TransactionError::Signature);
    };
    let mut message = Vec::new();
    put_list(&mut message, &signed);
    let sender = signer(&keccak256(&message), is_odd, &r, &s).ok_or(TransactionError::Signature)?;
    Ok(Transaction {
        kind: 0,
        chain_id,
        nonce,
        max_priority_fee: gas_price,
        max_fee: gas_price,
        gas,
        to,
        value,
        data,
        access_list: Vec::new(),
        max_blob_fee: u256::ZERO,
        blob_hashes: Vec::new(),
        authorizations: Vec::new(),
        sender,
    })
}

fn decode_typed(kind: u8, bytes: &[u8]) -> Result<Transaction, TransactionError> {
    let mut reader = Reader::of_list(bytes)?;
    let start = reader.rest();
    let chain_id = reader.u64()?;
    let nonce = reader.u64()?;
    let max_priority_fee = reader.u256()?;
    let max_fee = if kind == 1 {
        max_priority_fee
    } else {
        reader.u256()?
    };
    let gas = reader.u64()?;
    let to = reader.optional_address()?;
    let value = reader.u256()?;
    let data = reader.bytes()?.to_vec();
    let access_list = decode_access_list(reader.list()?)?;
    let mut max_blob_fee = u256::ZERO;
    let mut blob_hashes = Vec::new();
    if kind == 3 {
        max_blob_fee = reader.u256()?;
        let mut items = reader.list()?;
        while !items.is_empty() {
            blob_hashes.push(items.hash()?);
        }
    }
    let mut authorizations = Vec::new();
    if kind == 4 {
        let mut items = reader.list()?;
        while !items.is_empty() {
            authorizations.push(decode_authorization(items.list()?)?);
        }
    }
    let signed = &start[..start.len() - reader.rest().len()];
    let y_parity = reader.u256()?;
    let r = reader.u256()?;
    let s = reader.u256()?;
    reader.finish()?;

    if y_parity > u256::ONE {
        return Err(TransactionError::Signature);
    }
    let mut message = vec![kind];
    put_list(&mut message, signed);
    let sender = signer(&keccak256(&message), !y_parity.is_zero(), &r, &s)
        .ok_or(TransactionError::Signature)?;
    Ok(Transaction {
        kind,
        chain_id: Some(chain_id),
        nonce,
        max_priority_fee,
        max_fee,
        gas,
        to,
        value,
        data,
        access_list,
        max_blob_fee,
        blob_hashes,
        authorizations,
        sender,
    })
}

fn decode_access_list(mut items: Reader) -> Result<Vec<Access>, TransactionError> {
    let mut out = Vec::new();
    while !items.is_empty() {
        let mut item = items.list()?;
        let address = item.address()?;
        let mut keys = item.list()?;
        item.finish()?;
        let mut slots = Vec::new();
        while !keys.is_empty() {
            slots.push(U256::from_be_slice(&keys.hash()?));
        }
        out.push(Access { address, slots });
    }
    Ok(out)
}

fn decode_authorization(mut item: Reader) -> Result<Authorization, TransactionError> {
    let chain_id = item.u256()?;
    let address = item.address()?;
    let nonce = item.u64()?;
    let y_parity = item.u64()?;
    if y_parity > 255 {
        return Err(TransactionError::Encoding(rlp::RlpError::WrongLength));
    }
    let r = item.u256()?;
    let s = item.u256()?;
    item.finish()?;
    Ok(Authorization {
        chain_id,
        address,
        nonce,
        y_parity: y_parity as u8,
        r,
        s,
    })
}
