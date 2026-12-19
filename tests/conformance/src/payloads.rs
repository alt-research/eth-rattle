// Tests of the Engine API: blocks as the consensus layer hands them over.

use std::collections::BTreeMap;

use chain::{Config, Error, Head, Header, NO_OMMERS, Rules, execute_block};
use engine::read_payload;
use evm::Hash;
use hashes::keccak256;
use json::Json;
use u256::U256;

use crate::fixture::{address, bytes, chain_id, config, hash, number, small, state};
use crate::reasons;
use crate::report::{Report, to_hex};

/// Reads a header that a test gives field by field, and checks its hash.
fn header(fields: &Json, config: &Config) -> Result<Header, String> {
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
        base_fee: number(fields, "baseFeePerGas")?,
        withdrawals_root: optional("withdrawalsRoot")?.to_be_bytes(),
        blob_gas_used: to_small(optional("blobGasUsed")?)?,
        excess_blob_gas: to_small(optional("excessBlobGas")?)?,
        parent_beacon_root: optional("parentBeaconBlockRoot")?.to_be_bytes(),
        requests_hash: optional("requestsHash")?.to_be_bytes(),
        access_list_hash: optional("blockAccessListHash")?.to_be_bytes(),
        slot_number: to_small(optional("slotNumber")?)?,
    };
    let rules = config.rules_at(header.timestamp).ok_or("no first fork")?;
    if keccak256(&header.encode(rules.fork)) != header.hash || header.ommers_hash != NO_OMMERS {
        return Err("the first header has another hash".to_string());
    }
    Ok(header)
}

/// A number that is written in base 10, as the methods' versions are.
fn decimal<T: std::str::FromStr>(value: &Json) -> Option<T> {
    match value {
        Json::Number(text) | Json::Text(text) => text.parse().ok(),
        _ => None,
    }
}

/// Takes one payload on top of its parent. The outer error is for a payload
/// that should have had another outcome.
fn take(
    config: &Config,
    heads: &BTreeMap<Hash, Head>,
    entry: &Json,
) -> Result<Option<Head>, String> {
    let version = entry.get("newPayloadVersion").and_then(decimal);
    let parameters = entry.get("params").ok_or("no params")?.items();
    let reason = entry.get("validationError").and_then(Json::text);
    let code: Option<i64> = entry.get("errorCode").and_then(decimal);

    let payload = match read_payload(config, version.ok_or("no version")?, parameters) {
        Ok(payload) => payload,
        Err(error) => {
            if error.code() != code {
                return Err(format!("refused by {error:?}, but expected {code:?}"));
            }
            return match (code, reason) {
                (Some(_), _) => Ok(None),
                (None, Some(reason)) => reasons::check_payload(reason, &error).map(|()| None),
                (None, None) => Err(format!("invalid by {error:?}")),
            };
        }
    };
    if let Some(code) = code {
        return Err(format!("taken, but expected the error {code}"));
    }
    let result = match heads.get(&payload.parent_hash) {
        Some(parent) => execute_block(config, parent, &payload.block),
        None => Err(Error::ParentHash),
    };
    match (result, reason) {
        (Ok(head), None) => Ok(Some(head)),
        (Ok(_), Some(reason)) => Err(format!("valid, but expected {reason}")),
        (Err(error), None) => Err(format!("invalid by {error:?}")),
        (Err(error), Some(reason)) => reasons::check(reason, &error).map(|()| None),
    }
}

/// The test's first block, with the state after it.
pub fn first_head(test: &Json, config: &Config) -> Result<Head, String> {
    let mut state = state(test.get("pre").ok_or("no pre")?)?;
    let first = test.get("genesisBlockHeader").ok_or("no first header")?;
    let header = header(first, config)?;
    let root = state.commit().map_err(|error| format!("{error:?}"))?;
    if root != header.state_root {
        return Err(format!("the first state root is {}", to_hex(&root)));
    }
    Ok(Head::new(header, state))
}

fn run_one(test: &Json, mut config: Config) -> Result<(), String> {
    config.chain_id = chain_id(test)?;
    let first = first_head(test, &config)?;
    let mut last = first.header.hash;
    let mut heads = BTreeMap::new();
    heads.insert(last, first);
    let payloads = test.get("engineNewPayloads").ok_or("no payloads")?.items();
    for (i, entry) in payloads.iter().enumerate() {
        if let Some(head) =
            take(&config, &heads, entry).map_err(|why| format!("payload {i} is {why}"))?
        {
            last = head.header.hash;
            heads.insert(last, head);
        }
    }
    if last != hash(test, "lastblockhash")? {
        return Err(format!("the last block is {}", to_hex(&last)));
    }
    // The tests of syncing have one more block, which makes a client fetch the
    // others. Here they are all known by then.
    if let Some(entry) = test.get("syncPayload") {
        take(&config, &heads, entry).map_err(|why| format!("the last payload is {why}"))?;
    }
    Ok(())
}

pub fn run(contents: &Json, bogota: Rules, report: &mut Report) {
    for (name, test) in contents.members() {
        let network = match (test.get("network"), test.get("engineNewPayloads")) {
            (Some(Json::Text(network)), Some(_)) => network,
            _ => {
                report.skip("not a test of the Engine API");
                continue;
            }
        };
        match config(test, network, bogota) {
            Some(config) => report.check(name, run_one(test, config)),
            None => report.skip(&format!("network {network}")),
        }
    }
}
