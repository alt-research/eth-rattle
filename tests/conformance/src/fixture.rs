// What state tests and blockchain tests have in common.

use std::collections::BTreeMap;

use chain::{Config, Header, MAINNET_DEPOSIT_CONTRACT, NO_OMMERS, Rules};
use evm::{Address, Fork, Hash, State};
use hashes::keccak256;
use json::Json;
use u256::U256;

/// A member's bytes, or an error that names it.
pub fn bytes(object: &Json, name: &str) -> Result<Vec<u8>, String> {
    let value = object.get(name).ok_or(format!("no {name}"))?;
    value.bytes().ok_or(format!("{name} isn't hexadecimal"))
}

pub fn to_number(bytes: &[u8]) -> Result<U256, String> {
    if bytes.len() > 32 {
        return Err("a number has more than 256 bits".to_string());
    }
    Ok(U256::from_be_slice(bytes))
}

pub fn number(object: &Json, name: &str) -> Result<U256, String> {
    to_number(&bytes(object, name)?)
}

pub fn small(object: &Json, name: &str) -> Result<u64, String> {
    let value = number(object, name)?;
    value.to_u64().ok_or(format!("{name} is too large"))
}

pub fn to_address(bytes: &[u8]) -> Result<Address, String> {
    let mut out = [0u8; 20];
    if bytes.len() != 20 {
        return Err("an address isn't 20 bytes long".to_string());
    }
    out.copy_from_slice(bytes);
    Ok(out)
}

pub fn address(object: &Json, name: &str) -> Result<Address, String> {
    to_address(&bytes(object, name)?)
}

pub fn hash(object: &Json, name: &str) -> Result<Hash, String> {
    Ok(number(object, name)?.to_be_bytes())
}

/// Reads a header that a test gives field by field, and checks its hash.
pub fn header(fields: &Json, config: &Config) -> Result<Header, String> {
    let optional = |name: &str| match fields.get(name) {
        Some(_) => number(fields, name),
        None => Ok(u256::ZERO),
    };
    let to_small = |value: U256| value.to_u64().ok_or("a number is too large");
    let header = Header {
        hash: hash(fields, "hash")?,
        parent_hash: hash(fields, "parentHash")?,
        ommers_hash: hash(fields, "uncleHash")?,
        coinbase: address(fields, "coinbase")?,
        state_root: hash(fields, "stateRoot")?,
        transactions_root: hash(fields, "transactionsTrie")?,
        receipts_root: hash(fields, "receiptTrie")?,
        logs_bloom: bytes(fields, "bloom")?,
        difficulty: number(fields, "difficulty")?,
        number: small(fields, "number")?,
        gas_limit: small(fields, "gasLimit")?,
        gas_used: small(fields, "gasUsed")?,
        timestamp: small(fields, "timestamp")?,
        extra_data: bytes(fields, "extraData")?,
        prev_randao: hash(fields, "mixHash")?,
        nonce: bytes(fields, "nonce")?,
        base_fee: optional("baseFeePerGas")?,
        withdrawals_root: optional("withdrawalsRoot")?.to_be_bytes(),
        blob_gas_used: to_small(optional("blobGasUsed")?)?,
        excess_blob_gas: to_small(optional("excessBlobGas")?)?,
        parent_beacon_root: optional("parentBeaconBlockRoot")?.to_be_bytes(),
        requests_hash: optional("requestsHash")?.to_be_bytes(),
        access_list_hash: optional("blockAccessListHash")?.to_be_bytes(),
        slot_number: to_small(optional("slotNumber")?)?,
        combined_proof_hash: optional("dependencyProofHash")?.to_be_bytes(),
        left_out_hash: optional("blockDepsHash")?.to_be_bytes(),
    };
    let rules = config.rules_of(header.number, header.timestamp, &header.difficulty);
    let rules = rules.ok_or("no first fork")?;
    if keccak256(&header.encode(rules.fork)) != header.hash || header.ommers_hash != NO_OMMERS {
        return Err("the first header has another hash".to_string());
    }
    Ok(header)
}

/// The state that a test gives account by account.
pub fn state(accounts: &Json) -> Result<State, String> {
    let mut out = State::new();
    for (name, account) in accounts.members() {
        let mut storage = BTreeMap::new();
        if let Some(slots) = account.get("storage") {
            for (key, value) in slots.members() {
                let key = to_number(&json::hex(key).ok_or("a bad storage key")?)?;
                let value = to_number(&value.bytes().ok_or("a bad storage value")?)?;
                if !value.is_zero() {
                    storage.insert(key, value);
                }
            }
        }
        out.insert_account(
            to_address(&json::hex(name).ok_or("a bad address")?)?,
            small(account, "nonce")?,
            number(account, "balance")?,
            bytes(account, "code")?,
            storage,
        );
    }
    Ok(out)
}

/// The rules of a fork by its name, with those to use for Bogota, of which each
/// test network has its own version.
pub fn rules(name: &str, bogota: Rules) -> Option<Rules> {
    Some(match name {
        "Frontier" => Rules::FRONTIER,
        "Homestead" => Rules::HOMESTEAD,
        "EIP150" | "TangerineWhistle" => Rules::TANGERINE,
        "EIP158" | "SpuriousDragon" => Rules::SPURIOUS,
        "Byzantium" => Rules::BYZANTIUM,
        "Constantinople" => Rules::CONSTANTINOPLE,
        "ConstantinopleFix" | "Petersburg" => Rules::PETERSBURG,
        "Istanbul" => Rules::ISTANBUL,
        "MuirGlacier" | "EIP2384" => Rules::MUIR_GLACIER,
        "Berlin" => Rules::BERLIN,
        "London" => Rules::LONDON,
        "ArrowGlacier" => Rules::ARROW_GLACIER,
        "GrayGlacier" => Rules::GRAY_GLACIER,
        "Paris" | "Merge" => Rules::PARIS,
        "Shanghai" => Rules::SHANGHAI,
        "Cancun" => Rules::CANCUN,
        "Prague" => Rules::PRAGUE,
        "Osaka" => Rules::OSAKA,
        "BPO1" => Rules::BPO1,
        "BPO2" => Rules::BPO2,
        "Amsterdam" => Rules::AMSTERDAM,
        "Bogota" => bogota,
        _ => return None,
    })
}

/// The rules of a fork that changes only the numbers for blobs, and that isn't
/// planned for any network yet, so that just the test has those numbers.
fn rules_in(test: &Json, name: &str, bogota: Rules) -> Option<Rules> {
    let fork = match name.split_once("BPO")?.0 {
        "" => Fork::Osaka,
        "Amsterdam" => Fork::Amsterdam,
        "Bogota" => bogota.fork,
        _ => return None,
    };
    let blobs = test.get("config")?.get("blobSchedule")?.get(name)?;
    Some(Rules {
        fork,
        blob_target: small(blobs, "target").ok()?,
        blob_max: small(blobs, "max").ok()?,
        blob_fraction: small(blobs, "baseFeeUpdateFraction").ok()?,
        ..Rules::PARIS
    })
}

/// The chain id that a test gives, or else mainnet's.
pub fn chain_id(test: &Json) -> Result<u64, String> {
    match test.get("config") {
        Some(fields) if fields.get("chainid").is_some() => small(fields, "chainid"),
        _ => Ok(1),
    }
}

/// The schedule that the name of a test's network stands for, such as `Osaka`,
/// `PragueToOsakaAtTime15k`, `BerlinToLondonAt5`, which names a block, or
/// `ArrowGlacierToParisAtDiffC0000`.
pub fn config(test: &Json, network: &str, bogota: Rules) -> Option<Config> {
    let rules = |name: &str| rules(name, bogota).or_else(|| rules_in(test, name, bogota));
    let mut config = Config {
        chain_id: 1,
        deposit_contract: MAINNET_DEPOSIT_CONTRACT,
        before_merge: Vec::new(),
        terminal_difficulty: u256::ZERO,
        dao_block: None,
        other_blocks: Vec::new(),
        forks: Vec::new(),
        end: None,
    };
    let (before, rest) = match network.split_once("To") {
        Some((before, rest)) => (before, Some(rest)),
        None => (network, None),
    };
    let first = rules(before)?;
    if first.fork < Fork::Paris {
        config.before_merge.push((0, first));
        config.forks.push((0, Rules::PARIS));
        config.terminal_difficulty = u256::MAX;
        if let Some(rest) = rest {
            let (after, start) = rest.split_once("At")?;
            if let Some(difficulty) = start.strip_prefix("Diff") {
                let difficulty = u64::from_str_radix(difficulty, 16).ok()?;
                config.terminal_difficulty = U256::from_u64(difficulty);
                config.forks = vec![(0, rules(after)?)];
            } else if after == "Dao" {
                config.dao_block = Some(start.parse().ok()?);
            } else {
                config
                    .before_merge
                    .push((start.parse().ok()?, rules(after)?));
            }
        }
        return Some(config);
    }
    config.forks = match rest {
        None => vec![(0, first)],
        Some(rest) => {
            let (after, time) = rest.split_once("AtTime")?;
            let time = time.strip_suffix('k')?.parse::<u64>().ok()? * 1000;
            // `AmsterdamToBPOIncrease` goes to `AmsterdamBPOIncrease`.
            let after = rules(after).or_else(|| rules(&format!("{before}{after}")));
            vec![(0, first), (time, after?)]
        }
    };
    Some(config)
}
