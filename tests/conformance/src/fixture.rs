// What state tests and blockchain tests have in common.

use std::collections::BTreeMap;

use chain::{Config, MAINNET_DEPOSIT_CONTRACT, Rules};
use evm::{Address, Fork, Hash, State};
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
    })
}

/// The chain id that a test gives, or else mainnet's.
pub fn chain_id(test: &Json) -> Result<u64, String> {
    match test.get("config") {
        Some(fields) if fields.get("chainid").is_some() => small(fields, "chainid"),
        _ => Ok(1),
    }
}

/// The schedule that the name of a test's network stands for, such as `Osaka`
/// or `PragueToOsakaAtTime15k`.
pub fn config(test: &Json, network: &str, bogota: Rules) -> Option<Config> {
    let rules = |name: &str| rules(name, bogota).or_else(|| rules_in(test, name, bogota));
    let forks = match network.split_once("To") {
        None => vec![(0, rules(network)?)],
        Some((before, rest)) => {
            let (after, time) = rest.split_once("AtTime")?;
            let time = time.strip_suffix('k')?.parse::<u64>().ok()? * 1000;
            // `AmsterdamToBPOIncrease` goes to `AmsterdamBPOIncrease`.
            let after = rules(after).or_else(|| rules(&format!("{before}{after}")));
            vec![(0, rules(before)?), (time, after?)]
        }
    };
    Some(Config {
        chain_id: 1,
        deposit_contract: MAINNET_DEPOSIT_CONTRACT,
        forks,
        end: None,
    })
}
