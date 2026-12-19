// Genesis files in geth's format: a network's configuration, its first header
// and its first state.

use std::collections::BTreeMap;

use chain::{Config, Head, Header, MAINNET_DEPOSIT_CONTRACT, NO_OMMERS, Rules};
use evm::{Address, Fork, Hash, State};
use hashes::{keccak256, sha256};
use json::Json;
use trie::EMPTY_ROOT;
use u256::U256;

/// The base fee of a first block that doesn't give one, from EIP-1559.
const FIRST_BASE_FEE: u64 = 1_000_000_000;

/// The forks in a configuration, by the names of their times and of their
/// entries in the blob schedule.
const FORKS: [(&str, &str, Rules); 8] = [
    ("shanghaiTime", "", Rules::SHANGHAI),
    ("cancunTime", "cancun", Rules::CANCUN),
    ("pragueTime", "prague", Rules::PRAGUE),
    ("osakaTime", "osaka", Rules::OSAKA),
    ("bpo1Time", "bpo1", Rules::BPO1),
    ("bpo2Time", "bpo2", Rules::BPO2),
    ("amsterdamTime", "amsterdam", Rules::AMSTERDAM),
    ("bogotaTime", "bogota", Rules::BOGOTA1),
];
/// Forks that aren't supported, so that the chain ends where one starts.
const LATER_FORKS: [&str; 3] = ["bpo3Time", "bpo4Time", "bpo5Time"];

/// Reads a number, which can be one in JSON, or a string in base 10 or 16.
fn to_number(value: &Json) -> Option<U256> {
    let text = match value {
        Json::Number(text) => text,
        Json::Text(text) => text,
        _ => return None,
    };
    if text.starts_with("0x") {
        let bytes = json::hex(text)?;
        if bytes.len() > 32 {
            return None;
        }
        return Some(U256::from_be_slice(&bytes));
    }
    let mut out = u256::ZERO;
    for &digit in text.as_bytes() {
        if !digit.is_ascii_digit() {
            return None;
        }
        out = out
            .checked_mul(&U256::from_u64(10))?
            .checked_add(&U256::from_u64((digit - b'0') as u64))?;
    }
    Some(out)
}

/// A member that isn't missing or null.
fn member<'a>(object: &'a Json, name: &str) -> Option<&'a Json> {
    match object.get(name) {
        Some(Json::Null) => None,
        found => found,
    }
}

fn number(object: &Json, name: &str, default: U256) -> Result<U256, String> {
    match member(object, name) {
        None => Ok(default),
        Some(value) => to_number(value).ok_or(format!("{name} isn't a number")),
    }
}

fn small(object: &Json, name: &str, default: u64) -> Result<u64, String> {
    let value = number(object, name, U256::from_u64(default))?;
    value.to_u64().ok_or(format!("{name} is too large"))
}

fn bytes(object: &Json, name: &str) -> Result<Vec<u8>, String> {
    match member(object, name) {
        None => Ok(Vec::new()),
        Some(value) => value.bytes().ok_or(format!("{name} isn't hexadecimal")),
    }
}

fn hash(object: &Json, name: &str) -> Result<Hash, String> {
    Ok(number(object, name, u256::ZERO)?.to_be_bytes())
}

fn to_address(text: &str) -> Result<Address, String> {
    let bytes = json::hex(text).unwrap_or_default();
    let mut out = [0u8; 20];
    if bytes.len() != 20 {
        return Err(format!("{text} isn't an address"));
    }
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn config(fields: &Json) -> Result<Config, String> {
    let mut end: Option<u64> = None;
    for name in LATER_FORKS {
        if member(fields, name).is_some() {
            let time = small(fields, name, 0)?;
            if end.is_none() || end > Some(time) {
                end = Some(time);
            }
        }
    }
    let mut forks = vec![(0, Rules::PARIS)];
    for (time, name, mut rules) in FORKS {
        if member(fields, time).is_none() {
            continue;
        }
        let schedule = member(fields, "blobSchedule").and_then(|all| member(all, name));
        if let Some(blobs) = schedule {
            rules.blob_target = small(blobs, "target", rules.blob_target)?;
            rules.blob_max = small(blobs, "max", rules.blob_max)?;
            rules.blob_fraction = small(blobs, "baseFeeUpdateFraction", rules.blob_fraction)?;
        }
        forks.push((small(fields, time, 0)?, rules));
    }
    let deposit_contract = match member(fields, "depositContractAddress") {
        None => MAINNET_DEPOSIT_CONTRACT,
        Some(value) => to_address(value.text().ok_or("a bad deposit contract")?)?,
    };
    Ok(Config {
        chain_id: small(fields, "chainId", 1)?,
        deposit_contract,
        forks,
        end,
    })
}

fn state(accounts: &Json) -> Result<State, String> {
    let mut out = State::new();
    for (name, account) in accounts.members() {
        let mut storage = BTreeMap::new();
        if let Some(slots) = member(account, "storage") {
            for (key, value) in slots.members() {
                let key = to_number(&Json::Text(key.clone())).ok_or("a bad storage key")?;
                let value = to_number(value).ok_or("a bad storage value")?;
                if !value.is_zero() {
                    storage.insert(key, value);
                }
            }
        }
        out.insert_account(
            to_address(name)?,
            small(account, "nonce", 0)?,
            number(account, "balance", u256::ZERO)?,
            bytes(account, "code")?,
            storage,
        );
    }
    Ok(out)
}

/// Reads a parsed genesis file.
pub fn read(file: &Json) -> Result<(Config, Head), String> {
    let mut config = config(file.get("config").ok_or("no config")?)?;
    let mut state = state(file.get("alloc").ok_or("no alloc")?)?;
    let bogota = Rules::bogota_in(&mut state).fork;
    for (_, rules) in &mut config.forks {
        if rules.fork == Fork::Bogota1 {
            rules.fork = bogota;
        }
    }
    let timestamp = small(file, "timestamp", 0)?;
    let rules = config.rules_at(timestamp).ok_or("no fork at the start")?;
    let coinbase = number(file, "coinbase", u256::ZERO)?.to_address();
    let nonce = small(file, "nonce", 0)?;
    let state_root = state
        .commit()
        .map_err(|error| format!("the state: {error:?}"))?;
    let mut header = Header {
        hash: [0; 32],
        parent_hash: hash(file, "parentHash")?,
        ommers_hash: NO_OMMERS,
        coinbase,
        state_root,
        transactions_root: EMPTY_ROOT,
        receipts_root: EMPTY_ROOT,
        logs_bloom: vec![0; 256],
        difficulty: number(file, "difficulty", u256::ZERO)?,
        number: small(file, "number", 0)?,
        gas_limit: small(file, "gasLimit", 0)?,
        gas_used: small(file, "gasUsed", 0)?,
        timestamp,
        extra_data: bytes(file, "extraData")?,
        prev_randao: hash(file, "mixHash")?,
        nonce: nonce.to_be_bytes().to_vec(),
        base_fee: number(file, "baseFeePerGas", U256::from_u64(FIRST_BASE_FEE))?,
        withdrawals_root: [0; 32],
        blob_gas_used: 0,
        excess_blob_gas: 0,
        parent_beacon_root: [0; 32],
        requests_hash: [0; 32],
        access_list_hash: [0; 32],
        slot_number: 0,
    };
    if rules.fork >= Fork::Shanghai {
        header.withdrawals_root = EMPTY_ROOT;
    }
    if rules.fork >= Fork::Cancun {
        header.blob_gas_used = small(file, "blobGasUsed", 0)?;
        header.excess_blob_gas = small(file, "excessBlobGas", 0)?;
        header.parent_beacon_root = hash(file, "parentBeaconBlockRoot")?;
    }
    if rules.fork >= Fork::Prague {
        header.requests_hash = sha256(&[]);
    }
    if rules.fork >= Fork::Amsterdam {
        // The hash of an empty list.
        header.access_list_hash = NO_OMMERS;
        header.slot_number = small(file, "slotNumber", 0)?;
    }
    header.hash = keccak256(&header.encode(rules.fork));
    Ok((config, Head::new(header, state)))
}
