// Block headers.

use evm::{Address, Fork, Hash};
use hashes::keccak256;
use rlp::{Reader, RlpError, put_bytes, put_list, put_u64, put_u256};
use u256::U256;

use crate::block::Attributes;
use crate::config::{Config, Rules};
use crate::dao::{DAO_EXTRA_BLOCKS, DAO_EXTRA_DATA};
use crate::error::Error;

/// The hash of an empty list, for a block without uncles.
pub const NO_OMMERS: Hash = [
    0x1d, 0xcc, 0x4d, 0xe8, 0xde, 0xc7, 0x5d, 0x7a, 0xab, 0x85, 0xb5, 0x67, 0xb6, 0xcc, 0xd4, 0x1a,
    0xd3, 0x12, 0x45, 0x1b, 0x94, 0x8a, 0x74, 0x13, 0xf0, 0xa1, 0x42, 0xfd, 0x40, 0xd4, 0x93, 0x47,
];

const MIN_GAS_LIMIT: u64 = 5000;
const MAX_GAS_LIMIT: u64 = (1 << 63) - 1;
/// The base fee of the first block that has one.
pub const FIRST_BASE_FEE: u64 = 1_000_000_000;
const MIN_DIFFICULTY: u64 = 131_072;
/// Which part of the difficulty is one step up or down.
const DIFFICULTY_STEP: u64 = 2048;
/// After so many blocks each the bomb in the difficulty doubles.
const BOMB_PERIOD: u64 = 100_000;

/// A header. The fields that its fork doesn't have are zero.
#[derive(Clone, Debug, Default)]
pub struct Header {
    /// The hash of the header itself.
    pub hash: Hash,
    pub parent_hash: Hash,
    pub ommers_hash: Hash,
    pub coinbase: Address,
    pub state_root: Hash,
    pub transactions_root: Hash,
    pub receipts_root: Hash,
    pub logs_bloom: Vec<u8>,
    pub difficulty: U256,
    pub number: u64,
    pub gas_limit: u64,
    pub gas_used: u64,
    pub timestamp: u64,
    pub extra_data: Vec<u8>,
    /// Before the merge this is a part of the proof of work.
    pub prev_randao: Hash,
    pub nonce: Vec<u8>,
    pub base_fee: U256,
    pub withdrawals_root: Hash,
    pub blob_gas_used: u64,
    pub excess_blob_gas: u64,
    pub parent_beacon_root: Hash,
    pub requests_hash: Hash,
    /// The hash of the list of what the block reads and changes, from EIP-7928.
    pub access_list_hash: Hash,
    /// The number of the consensus layer's slot, from EIP-7843.
    pub slot_number: u64,
    /// The hash of the proof for the signatures that the block leaves out, from EIP-8288.
    pub combined_proof_hash: Hash,
    /// The hash of what those signatures say.
    pub left_out_hash: Hash,
}

fn sized(reader: &mut Reader, size: usize) -> Result<Vec<u8>, RlpError> {
    let bytes = reader.bytes()?;
    if bytes.len() != size {
        return Err(RlpError::WrongLength);
    }
    Ok(bytes.to_vec())
}

impl Header {
    /// Reads a header, which must have just the fields of its fork.
    pub fn decode(raw: &[u8], config: &Config) -> Result<(Header, Rules), Error> {
        let mut reader = Reader::of_list(raw)?;
        let mut header = Header {
            hash: keccak256(raw),
            parent_hash: reader.hash()?,
            ommers_hash: reader.hash()?,
            coinbase: reader.address()?,
            state_root: reader.hash()?,
            transactions_root: reader.hash()?,
            receipts_root: reader.hash()?,
            logs_bloom: sized(&mut reader, 256)?,
            difficulty: reader.u256()?,
            number: reader.u64()?,
            gas_limit: reader.u64()?,
            gas_used: reader.u64()?,
            timestamp: reader.u64()?,
            extra_data: reader.bytes()?.to_vec(),
            prev_randao: reader.hash()?,
            nonce: sized(&mut reader, 8)?,
            base_fee: u256::ZERO,
            withdrawals_root: [0; 32],
            blob_gas_used: 0,
            excess_blob_gas: 0,
            parent_beacon_root: [0; 32],
            requests_hash: [0; 32],
            access_list_hash: [0; 32],
            slot_number: 0,
            combined_proof_hash: [0; 32],
            left_out_hash: [0; 32],
        };
        let rules = config.rules_of(header.number, header.timestamp, &header.difficulty);
        let rules = match rules {
            Some(rules) => rules,
            None => return Err(Error::UnknownFork),
        };
        if rules.fork >= Fork::London {
            header.base_fee = reader.u256()?;
        }
        if rules.fork >= Fork::Shanghai {
            header.withdrawals_root = reader.hash()?;
        }
        if rules.fork >= Fork::Cancun {
            header.blob_gas_used = reader.u64()?;
            header.excess_blob_gas = reader.u64()?;
            header.parent_beacon_root = reader.hash()?;
        }
        if rules.fork >= Fork::Prague {
            header.requests_hash = reader.hash()?;
        }
        if rules.fork >= Fork::Amsterdam {
            header.access_list_hash = reader.hash()?;
            header.slot_number = reader.u64()?;
        }
        if rules.fork >= Fork::Bogota8288 {
            header.combined_proof_hash = reader.hash()?;
            header.left_out_hash = reader.hash()?;
        }
        reader.finish()?;
        Ok((header, rules))
    }

    /// The encoding of a header with the fields of `fork`.
    pub fn encode(&self, fork: Fork) -> Vec<u8> {
        let mut fields = Vec::new();
        put_bytes(&mut fields, &self.parent_hash);
        put_bytes(&mut fields, &self.ommers_hash);
        put_bytes(&mut fields, &self.coinbase);
        put_bytes(&mut fields, &self.state_root);
        put_bytes(&mut fields, &self.transactions_root);
        put_bytes(&mut fields, &self.receipts_root);
        put_bytes(&mut fields, &self.logs_bloom);
        put_u256(&mut fields, &self.difficulty);
        put_u64(&mut fields, self.number);
        put_u64(&mut fields, self.gas_limit);
        put_u64(&mut fields, self.gas_used);
        put_u64(&mut fields, self.timestamp);
        put_bytes(&mut fields, &self.extra_data);
        put_bytes(&mut fields, &self.prev_randao);
        put_bytes(&mut fields, &self.nonce);
        if fork >= Fork::London {
            put_u256(&mut fields, &self.base_fee);
        }
        if fork >= Fork::Shanghai {
            put_bytes(&mut fields, &self.withdrawals_root);
        }
        if fork >= Fork::Cancun {
            put_u64(&mut fields, self.blob_gas_used);
            put_u64(&mut fields, self.excess_blob_gas);
            put_bytes(&mut fields, &self.parent_beacon_root);
        }
        if fork >= Fork::Prague {
            put_bytes(&mut fields, &self.requests_hash);
        }
        if fork >= Fork::Amsterdam {
            put_bytes(&mut fields, &self.access_list_hash);
            put_u64(&mut fields, self.slot_number);
        }
        if fork >= Fork::Bogota8288 {
            put_bytes(&mut fields, &self.combined_proof_hash);
            put_bytes(&mut fields, &self.left_out_hash);
        }
        let mut out = Vec::new();
        put_list(&mut out, &fields);
        out
    }

    /// The start of a header for the block after `parent`, with what is known
    /// before the block is run.
    pub fn after(parent: &Header, rules: &Rules, wanted: &Attributes) -> Result<Header, Error> {
        if wanted.timestamp <= parent.timestamp {
            return Err(Error::Timestamp);
        }
        let is_since = |fork: Fork| rules.fork >= fork;
        Ok(Header {
            hash: [0; 32],
            parent_hash: parent.hash,
            ommers_hash: NO_OMMERS,
            coinbase: wanted.coinbase,
            state_root: [0; 32],
            transactions_root: [0; 32],
            receipts_root: [0; 32],
            logs_bloom: Vec::new(),
            difficulty: u256::ZERO,
            number: parent.number.checked_add(1).ok_or(Error::Number)?,
            gas_limit: next_gas_limit(parent.gas_limit, wanted.gas_limit),
            gas_used: 0,
            timestamp: wanted.timestamp,
            extra_data: Vec::new(),
            prev_randao: wanted.prev_randao,
            nonce: vec![0; 8],
            base_fee: next_base_fee(parent).ok_or(Error::BaseFee)?,
            withdrawals_root: [0; 32],
            blob_gas_used: 0,
            excess_blob_gas: if is_since(Fork::Cancun) {
                rules.excess_blob_gas(
                    parent.excess_blob_gas,
                    parent.blob_gas_used,
                    &parent.base_fee,
                )
            } else {
                0
            },
            parent_beacon_root: wanted.parent_beacon_root,
            requests_hash: [0; 32],
            access_list_hash: [0; 32],
            slot_number: wanted.slot_number,
            combined_proof_hash: [0; 32],
            left_out_hash: [0; 32],
        })
    }

    /// Checks what doesn't take running the block.
    pub fn validate(&self, parent: &Header, config: &Config, rules: &Rules) -> Result<(), Error> {
        if self.parent_hash != parent.hash {
            return Err(Error::ParentHash);
        }
        if parent.number.checked_add(1) != Some(self.number) {
            return Err(Error::Number);
        }
        if self.timestamp <= parent.timestamp {
            return Err(Error::Timestamp);
        }
        // With the base fee, the gas limit became twice what a block should use.
        let starts_london = config.starts_london(self.number);
        let gas_limit = if starts_london {
            parent.gas_limit.saturating_mul(2)
        } else {
            parent.gas_limit
        };
        if !is_near(self.gas_limit, gas_limit) {
            return Err(Error::GasLimit);
        }
        if self.gas_used > self.gas_limit {
            return Err(Error::GasUsedOverLimit);
        }
        let base_fee = if rules.fork < Fork::London {
            Some(u256::ZERO)
        } else if starts_london {
            Some(U256::from_u64(FIRST_BASE_FEE))
        } else {
            next_base_fee(parent)
        };
        if base_fee != Some(self.base_fee) {
            return Err(Error::BaseFee);
        }
        if self.extra_data.len() > 32 {
            return Err(Error::ExtraData);
        }
        if rules.fork < Fork::Paris {
            if next_difficulty(parent, self.timestamp, rules) != Some(self.difficulty) {
                return Err(Error::Difficulty);
            }
            if let Some(start) = config.dao_block {
                let is_marked = self.number >= start && self.number - start < DAO_EXTRA_BLOCKS;
                if is_marked && self.extra_data != DAO_EXTRA_DATA {
                    return Err(Error::ExtraData);
                }
            }
            return Ok(());
        }
        if !self.difficulty.is_zero() || self.ommers_hash != NO_OMMERS || self.nonce != [0u8; 8] {
            return Err(Error::ProofOfWork);
        }
        if rules.fork >= Fork::Cancun {
            let expected = rules.excess_blob_gas(
                parent.excess_blob_gas,
                parent.blob_gas_used,
                &parent.base_fee,
            );
            if self.excess_blob_gas != expected {
                return Err(Error::ExcessBlobGas);
            }
        }
        Ok(())
    }
}

/// Whether a gas limit may follow its parent's.
fn is_near(limit: u64, parent: u64) -> bool {
    let difference = if limit > parent {
        limit - parent
    } else {
        parent - limit
    };
    difference < parent / 1024 && (MIN_GAS_LIMIT..=MAX_GAS_LIMIT).contains(&limit)
}

/// The difficulty that a block at this time must have, up to the merge. There is
/// none if it is too large to be real.
pub fn next_difficulty(parent: &Header, timestamp: u64, rules: &Rules) -> Option<U256> {
    let elapsed = timestamp.saturating_sub(parent.timestamp);
    // By how many steps it goes up at most, and how many of them are lost
    // because of the time.
    let (up, lost) = if rules.fork < Fork::Homestead {
        (1, if elapsed < 13 { 0 } else { 2 })
    } else if rules.fork < Fork::Byzantium {
        (1, elapsed / 10)
    } else if parent.ommers_hash == NO_OMMERS {
        (1, elapsed / 9)
    } else {
        (2, elapsed / 9)
    };
    let step = parent.difficulty.div(&U256::from_u64(DIFFICULTY_STEP));
    let mut difficulty = if lost <= up {
        let change = step.checked_mul(&U256::from_u64(up - lost))?;
        parent.difficulty.checked_add(&change)?
    } else {
        let down = if lost - up > 99 { 99 } else { lost - up };
        let change = step.checked_mul(&U256::from_u64(down))?;
        parent.difficulty.checked_sub(&change)?
    };
    let periods = (parent.number + 1).saturating_sub(rules.bomb_delay) / BOMB_PERIOD;
    if periods >= 2 {
        let bomb = u256::ONE.shl(if periods < 258 {
            periods as usize - 2
        } else {
            return None;
        });
        difficulty = difficulty.checked_add(&bomb)?;
    }
    let least = U256::from_u64(MIN_DIFFICULTY);
    Some(if difficulty < least {
        least
    } else {
        difficulty
    })
}

/// The gas limit that is nearest to the wanted one, as far as a single block can
/// go.
fn next_gas_limit(parent: u64, wanted: u64) -> u64 {
    let most = (parent / 1024).saturating_sub(1);
    let mut limit = wanted;
    if limit > parent && limit - parent > most {
        limit = parent + most;
    }
    if limit < parent && parent - limit > most {
        limit = parent - most;
    }
    limit.clamp(MIN_GAS_LIMIT, MAX_GAS_LIMIT)
}

/// The base fee of the block after `parent`, by EIP-1559. There is none if
/// the numbers are too large to be real.
pub fn next_base_fee(parent: &Header) -> Option<U256> {
    let target = parent.gas_limit / 2;
    if parent.gas_used == target {
        return Some(parent.base_fee);
    }
    if target == 0 {
        return None;
    }
    let is_over = parent.gas_used > target;
    let distance = if is_over {
        parent.gas_used - target
    } else {
        target - parent.gas_used
    };
    let change = parent
        .base_fee
        .checked_mul(&U256::from_u64(distance))?
        .div(&U256::from_u64(target))
        .div(&U256::from_u64(8));
    if is_over {
        let change = if change.is_zero() { u256::ONE } else { change };
        parent.base_fee.checked_add(&change)
    } else {
        parent.base_fee.checked_sub(&change)
    }
}
