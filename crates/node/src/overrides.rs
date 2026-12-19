// Reading what somebody wants to be different before a call: in the state, and in
// the block that it runs in.

use chain::{AccountChange, BlockChange};
use evm::Hash;
use json::Json;
use u256::U256;

use crate::answer::{Failure, to_address, to_bytes, to_hash, to_number, to_wide, wrong};

/// How many accounts and slots a call can change.
const MOST_CHANGES: usize = 100_000;

fn slots(value: &Json) -> Result<Vec<(U256, U256)>, Failure> {
    let mut out = Vec::with_capacity(value.members().len());
    for (key, value) in value.members() {
        let key = to_wide(&Json::Text(key.clone()), "a slot")?;
        out.push((key, to_wide(value, "what a slot holds")?));
    }
    Ok(out)
}

/// Reads the changes to accounts, which are in an object by their addresses.
/// These come out sorted.
pub fn read_accounts(value: &Json) -> Result<Vec<AccountChange>, Failure> {
    let mut out = Vec::with_capacity(value.members().len());
    let mut count = 0;
    for (address, fields) in value.members() {
        let mut change = AccountChange {
            address: to_address(&Json::Text(address.clone()))?,
            ..AccountChange::default()
        };
        for (name, value) in fields.members() {
            if *value == Json::Null {
                continue;
            }
            match name.as_str() {
                "nonce" => change.nonce = Some(to_number(value)?),
                "balance" => change.balance = Some(to_wide(value, "a balance")?),
                "code" => change.code = Some(to_bytes(value, "the code")?),
                "state" => change.storage = Some(slots(value)?),
                "stateDiff" => change.slots = slots(value)?,
                "movePrecompileToAddress" => change.moves_to = Some(to_address(value)?),
                _ => return Err(wrong(&format!("an account has no {name} to change"))),
            }
        }
        if change.storage.is_some() && !change.slots.is_empty() {
            return Err(wrong("an account has both state and stateDiff"));
        }
        count += 1 + fields.get("state").map_or(0, |slots| slots.members().len());
        count += change.slots.len();
        if count > MOST_CHANGES {
            return Err(wrong("too many changes"));
        }
        out.push(change);
    }
    out.sort_by_key(|change| change.address);
    let mut i = 1;
    while i < out.len() {
        if out[i].address == out[i - 1].address {
            return Err(wrong("an account is there twice"));
        }
        i += 1;
    }
    Ok(out)
}

/// What only a simulated block can have, besides the rest.
#[derive(Default)]
pub struct Extras {
    pub beacon_root: Option<Hash>,
    /// Encoded.
    pub withdrawals: Option<Vec<Vec<u8>>>,
}

/// Reads the changes to a block.
pub fn read_block(value: &Json) -> Result<(BlockChange, Extras), Failure> {
    let mut change = BlockChange::default();
    let mut extras = Extras::default();
    for (name, value) in value.members() {
        if *value == Json::Null {
            continue;
        }
        match name.as_str() {
            "number" => change.number = Some(to_number(value)?),
            "difficulty" => change.difficulty = Some(to_wide(value, "the difficulty")?),
            "time" => change.timestamp = Some(to_number(value)?),
            "gasLimit" => change.gas_limit = Some(to_number(value)?),
            "feeRecipient" => change.coinbase = Some(to_address(value)?),
            "prevRandao" => change.prev_randao = Some(to_hash(value)?),
            "baseFeePerGas" => change.base_fee = Some(to_wide(value, "the base fee")?),
            "blobBaseFee" => change.blob_base_fee = Some(to_wide(value, "the blob base fee")?),
            "beaconRoot" => extras.beacon_root = Some(to_hash(value)?),
            "withdrawals" => {
                let items = engine::read_withdrawals(value)?;
                extras.withdrawals = Some(items);
            }
            _ => return Err(wrong(&format!("a block has no {name} to change"))),
        }
    }
    Ok((change, extras))
}

/// The same for a call that has no block of its own.
pub fn read_block_of_call(value: &Json) -> Result<BlockChange, Failure> {
    let (change, extras) = read_block(value)?;
    if extras.beacon_root.is_some() || extras.withdrawals.is_some() {
        return Err(wrong("this method can't change beaconRoot or withdrawals"));
    }
    Ok(change)
}
