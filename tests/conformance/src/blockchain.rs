// Blockchain tests: blocks on top of a first one, some of which aren't valid.

use std::collections::BTreeMap;

use chain::{Config, Error, Head, Header, Rules, execute_block, has_enough_headers};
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

/// Runs a valid block again from nothing but its witness.
fn check_witness(
    config: &Config,
    heads: &BTreeMap<Hash, Head>,
    block: &[u8],
    wanted: &Head,
) -> Result<(), String> {
    let parent = &heads[&wanted.header.parent_hash];
    let mut witness = parent
        .clone()
        .witness(config, block)
        .map_err(|error| format!("{error:?}"))?;
    let mut headers = Vec::new();
    let mut at = wanted.header.parent_hash;
    while let Some(head) = heads.get(&at) {
        let rules = config.rules_of(
            head.header.number,
            head.header.timestamp,
            &head.header.difficulty,
        );
        let rules = rules.ok_or("no fork for a header")?;
        witness.headers.push(head.header.encode(rules.fork));
        headers.push(head.header.clone());
        if has_enough_headers(&witness, &head.header) {
            break;
        }
        at = head.header.parent_hash;
    }
    headers.reverse();
    let run = |nodes: &[Vec<u8>]| {
        let codes = witness.codes.clone();
        match Head::from_witness(headers.clone(), nodes.to_vec(), codes) {
            Some(parent) => execute_block(config, &parent, block),
            None => Err(Error::ParentHash),
        }
    };
    match run(&witness.nodes) {
        Ok(head) if head.header.hash == wanted.header.hash => (),
        Ok(_) => return Err("it gives another block".to_string()),
        Err(error) => return Err(format!("{error:?}")),
    }
    if witness.nodes.is_empty() {
        // An empty block may need nothing of the state.
        return Ok(());
    }
    // With too little, nobody can say that the block is valid, or that it isn't.
    match run(&witness.nodes[..witness.nodes.len() / 2]) {
        Err(Error::Unknown(_)) => Ok(()),
        other => Err(format!("half of it gives {:?}", other.err())),
    }
}

fn run_one(
    test: &Json,
    network: &str,
    mut config: Config,
    with_witnesses: bool,
) -> Result<(), String> {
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
                if with_witnesses {
                    check_witness(&config, &heads, &block, &head)
                        .map_err(|why| format!("the witness of block {i}: {why}"))?;
                }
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

/// Runs the tests of a file. With witnesses, each valid block has to run again from what
/// it needs of the state.
pub fn run(contents: &Json, bogota: Rules, with_witnesses: bool, report: &mut Report) {
    for (name, test) in contents.members() {
        let network = match (test.get("network"), test.get("blocks")) {
            (Some(Json::Text(network)), Some(_)) => network,
            _ => {
                report.skip("not a blockchain test");
                continue;
            }
        };
        match config(test, network, bogota) {
            Some(config) => report.check(name, run_one(test, network, config, with_witnesses)),
            None => report.skip(&format!("network {network}")),
        }
    }
}
