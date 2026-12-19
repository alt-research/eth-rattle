// Blockchain tests: blocks on top of a first one, some of which aren't valid.

use std::collections::BTreeMap;

use chain::{Config, Error, Head, Header, Rules, execute_block};
use evm::Hash;
use json::Json;
use rlp::Reader;

use crate::fixture::{bytes, chain_id, config, hash, header, state};
use crate::reasons;
use crate::report::{Report, to_hex};

/// The hash of an encoded block's parent.
fn parent_of(block: &[u8]) -> Result<Hash, Error> {
    let mut header = Reader::of_list(block)?.list()?;
    Ok(header.hash()?)
}

fn import(config: &Config, heads: &BTreeMap<Hash, Head>, block: &[u8]) -> Result<Head, Error> {
    match heads.get(&parent_of(block)?) {
        Some(parent) => execute_block(config, parent, block),
        None => Err(Error::ParentHash),
    }
}

fn first_header(config: &Config, genesis: &[u8]) -> Result<Header, Error> {
    let raw = Reader::of_list(genesis)?.raw()?;
    Ok(Header::decode(raw, config)?.0)
}

/// Why a block isn't valid, if the test says so. Old ones can give a reason for
/// each fork.
fn reason<'a>(entry: &'a Json, network: &str) -> Option<&'a str> {
    for name in ["", "ALL", network] {
        if let Some(reason) = entry.get(&format!("expectException{name}")) {
            return reason.text();
        }
    }
    None
}

fn run_one(test: &Json, network: &str, mut config: Config) -> Result<(), String> {
    config.chain_id = chain_id(test)?;
    let mut state = state(test.get("pre").ok_or("no pre")?)?;
    let header = match test.get("genesisRLP") {
        Some(_) => {
            let genesis = bytes(test, "genesisRLP")?;
            first_header(&config, &genesis)
                .map_err(|error| format!("the first block has {error:?}"))?
        }
        None => header(
            test.get("genesisBlockHeader").ok_or("no first block")?,
            &config,
        )?,
    };
    let root = state.commit().map_err(|error| format!("{error:?}"))?;
    if root != header.state_root {
        return Err(format!("the first state root is {}", to_hex(&root)));
    }

    let mut last = header.hash;
    let mut heads = BTreeMap::new();
    heads.insert(header.hash, Head::new(header, state));
    for (i, entry) in test
        .get("blocks")
        .ok_or("no blocks")?
        .items()
        .iter()
        .enumerate()
    {
        let block = bytes(entry, "rlp")?;
        let expected = reason(entry, network);
        // Old tests don't say why a block isn't valid, only leave out what it has.
        let is_valid = expected.is_none() && entry.get("blockHeader").is_some();
        match (import(&config, &heads, &block), expected) {
            (Ok(_), _) if !is_valid => {
                let reason = expected.unwrap_or("that it isn't");
                return Err(format!("block {i} is valid, but expected {reason}"));
            }
            (Ok(_), Some(_)) => {}
            (Err(error), None) if is_valid => {
                return Err(format!("block {i} is invalid by {error:?}"));
            }
            (Err(_), None) => {}
            (Ok(head), None) => {
                last = head.header.hash;
                heads.insert(last, head);
            }
            (Err(error), Some(reason)) => {
                reasons::check(reason, &error).map_err(|why| format!("block {i} is {why}"))?;
            }
        }
    }
    let wanted = hash(test, "lastblockhash")?;
    if last != wanted && !heads.contains_key(&wanted) {
        return Err(format!("the last block is {}", to_hex(&last)));
    }
    Ok(())
}

pub fn run(contents: &Json, bogota: Rules, report: &mut Report) {
    for (name, test) in contents.members() {
        let network = match (test.get("network"), test.get("blocks")) {
            (Some(Json::Text(network)), Some(_)) => network,
            _ => {
                report.skip("not a blockchain test");
                continue;
            }
        };
        match config(test, network, bogota) {
            Some(config) => report.check(name, run_one(test, network, config)),
            None => report.skip(&format!("network {network}")),
        }
    }
}
