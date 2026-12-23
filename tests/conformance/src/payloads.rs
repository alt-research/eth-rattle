// Tests of the Engine API: blocks as the consensus layer hands them over.

use std::collections::BTreeMap;

use chain::{CombinedProof, Config, Error, Extras, Head, Rules};
use engine::read_payload;
use evm::Hash;
use json::Json;

use crate::fixture::{chain_id, config, hash, header, state};
use crate::reasons;
use crate::report::{Report, to_hex};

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
        Some(parent) => {
            // As a client does, if the block is worth it.
            let mut next = parent.clone();
            let extras = Extras {
                access_list: &payload.access_list,
                threads: 2,
                proof: match &payload.combined_proof {
                    Some(proof) => CombinedProof::Given(proof),
                    None => CombinedProof::Missing,
                },
                ..Extras::default()
            };
            next.advance(config, &payload.block, extras).map(|_| next)
        }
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
