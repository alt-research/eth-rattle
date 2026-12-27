// Blockchain tests: blocks on top of a first one, some of which aren't valid.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::time::{Duration, Instant};

use chain::{Attributes, Choosing, TimeLimits, decode_block};
use chain::{CombinedProof, Extras, left_out};
use chain::{Config, Error, Head, Header, Rules, has_enough_headers};
use evm::{Fork, Hash, Unknown, Witness};
use json::Json;
use rlp::Reader;
use trie::TrieError;

use crate::fixture::{bytes, chain_id, config, hash, header, state};
use crate::flat::Watched;
use crate::reasons;
use crate::report::{Report, to_hex};
use crate::together;

/// The hash of an encoded block's parent.
fn parent_of(block: &[u8]) -> Result<Hash, Error> {
    let mut header = Reader::of_list(block)?.list()?;
    Ok(header.hash()?)
}

/// Runs a block after its parent.
fn run_after(
    config: &Config,
    parent: &Head,
    block: &[u8],
    proof: CombinedProof,
) -> Result<Head, Error> {
    let mut next = parent.clone();
    let extras = Extras {
        proof,
        ..Extras::default()
    };
    next.advance(config, block, extras)?;
    Ok(next)
}

fn import(
    config: &Config,
    heads: &BTreeMap<Hash, Head>,
    block: &[u8],
    proof: Option<&[u8]>,
) -> Result<Head, Error> {
    let proof = proof.map_or(CombinedProof::Missing, CombinedProof::Given);
    match heads.get(&parent_of(block)?) {
        Some(parent) => run_after(config, parent, block, proof),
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

/// Some bytes as text that isn't too long.
fn shortened(bytes: &[u8]) -> String {
    let start = to_hex(&bytes[..std::cmp::min(bytes.len(), 40)]);
    format!("{start} ({} bytes)", bytes.len())
}

/// Compares a witness with the one that the test has.
fn compare_witness(found: &Witness, wanted: &Json) -> Result<(), String> {
    let (mut nodes, mut codes) = (found.nodes.clone(), found.codes.clone());
    nodes.sort();
    codes.sort();
    let mut headers = found.headers.clone();
    headers.reverse();
    for (name, found) in [("state", nodes), ("codes", codes), ("headers", headers)] {
        let mut wanted_items = Vec::new();
        for item in wanted.get(name).ok_or("no list in the witness")?.items() {
            wanted_items.push(item.bytes().ok_or("a bad witness")?);
        }
        if found != wanted_items {
            let mut why = format!("{name} has {} items", found.len());
            for item in &found {
                if !wanted_items.contains(item) {
                    why.push_str(&format!(", too many: {}", shortened(item)));
                }
            }
            for item in &wanted_items {
                if !found.contains(item) {
                    why.push_str(&format!(", missing: {}", shortened(item)));
                }
            }
            return Err(why);
        }
    }
    Ok(())
}

/// Runs a valid block again from nothing but its witness.
fn check_witness(
    config: &Config,
    heads: &BTreeMap<Hash, Head>,
    block: &[u8],
    wanted: &Head,
    expected: Option<&Json>,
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
    if let Some(expected) = expected {
        compare_witness(&witness, expected)?;
    }
    let run = |nodes: &[Vec<u8>], codes: &[Vec<u8>], headers: &[Header]| match Head::from_witness(
        headers.to_vec(),
        nodes.to_vec(),
        codes.to_vec(),
    ) {
        Some(parent) => run_after(config, &parent, block, CombinedProof::Checked),
        None => Err(Error::ParentHash),
    };
    let (nodes, codes) = (&witness.nodes, &witness.codes);
    match run(nodes, codes, &headers) {
        Ok(head) if head.header.hash == wanted.header.hash => (),
        Ok(_) => return Err("it gives another block".to_string()),
        // The headers don't say which ommers the last blocks have, and this block may have one of
        // them again.
        Err(Error::Unknown(Unknown::Trie(TrieError::Missing(hash))))
            if headers.iter().any(|header| header.ommers_hash == hash) =>
        {
            return Ok(());
        }
        Err(error) => return Err(format!("{error:?}")),
    }
    // With too little, nobody can say that the block isn't valid. It may still be, if nobody
    // needs what is missing, or if the block makes that anew itself.
    let mut missing = Vec::new();
    for index in spread(nodes.len()) {
        let nodes = [&nodes[..index], &nodes[index + 1..]].concat();
        missing.push((format!("node {index}"), run(&nodes, codes, &headers)));
    }
    for index in spread(codes.len()) {
        let codes = [&codes[..index], &codes[index + 1..]].concat();
        missing.push((format!("code {index}"), run(nodes, &codes, &headers)));
    }
    // The last one is the parent.
    for from in 1..headers.len() {
        missing.push((
            format!("{from} headers"),
            run(nodes, codes, &headers[from..]),
        ));
    }
    if !nodes.is_empty() {
        let half = run(&nodes[..nodes.len() / 2], codes, &headers);
        if half.is_ok() {
            return Err("half of it is enough".to_string());
        }
        missing.push(("half of the nodes".to_string(), half));
    }
    for (what, found) in missing {
        match found {
            Ok(head) if head.header.hash == wanted.header.hash => (),
            Err(Error::Unknown(_)) => (),
            other => return Err(format!("without {what} it gives {:?}", other.err())),
        }
    }
    Ok(())
}

/// At most this many parts of each kind are left out of a witness, one at a time.
const MOST_LEFT_OUT: usize = 24;

/// Some of the numbers below `count`, from all over.
fn spread(count: usize) -> Vec<usize> {
    let mut out = Vec::new();
    for i in 0..count.min(MOST_LEFT_OUT) {
        out.push(i * count / count.min(MOST_LEFT_OUT));
    }
    out
}

/// With fewer bytes than this, a block has room for all transactions of the one that it
/// is made after. A block of this node's own is never as large as one may be.
const SMALL_BLOCK: usize = 7 << 20;

/// How many milliseconds choosing transactions for this node's own block may take, and one
/// of them.
const OWN_TIME: [u64; 2] = [400, 200];
/// After so many milliseconds a consensus client may give up.
const MOST_TIME: u128 = 1000;

/// Makes a block from what the consensus layer knows of a valid one and from its
/// transactions, which has to give the same block. Returns whether there is anything to
/// make, as there isn't before the merge.
fn check_build(
    config: &Config,
    parent: &Head,
    block: &[u8],
    wanted: &Header,
    in_time: bool,
) -> Result<bool, String> {
    let rules = config.rules_of(wanted.number, wanted.timestamp, &wanted.difficulty);
    if rules.is_none_or(|rules| rules.fork < Fork::Paris) {
        return Ok(false);
    }
    let body = decode_block(block).map_err(|error| format!("{error:?}"))?;
    let rules = rules.map_or(Fork::Paris, |rules| rules.fork);
    if left_out(&body.transactions, rules).is_ok_and(|all| !all.is_empty()) {
        // Nobody can make it without the signatures.
        return Ok(false);
    }
    let attributes = Attributes {
        timestamp: wanted.timestamp,
        prev_randao: wanted.prev_randao,
        coinbase: wanted.coinbase,
        withdrawals: body.withdrawals.unwrap_or_default(),
        parent_beacon_root: wanted.parent_beacon_root,
        slot_number: wanted.slot_number,
        gas_limit: wanted.gas_limit,
        listed: Vec::new(),
    };
    if in_time {
        let mut parent = parent.clone();
        let start = Instant::now();
        let choosing = Choosing {
            time: Some(TimeLimits {
                end: start + Duration::from_millis(OWN_TIME[0]),
                each: Duration::from_millis(OWN_TIME[1]),
                urgent: Arc::new(AtomicUsize::new(0)),
            }),
            ..Choosing::most(u64::MAX)
        };
        let made = parent.build(config, &attributes, &body.transactions, choosing);
        let time = start.elapsed().as_millis();
        made.map_err(|error| format!("{error:?}"))?;
        if time > MOST_TIME {
            return Err(format!("it took {time} ms"));
        }
        return Ok(true);
    }
    // First just these transactions, and then the best of them in limited time, as for a
    // validator. They come in the best order already.
    for has_all in [true, false] {
        if !has_all && block.len() > SMALL_BLOCK {
            break;
        }
        let hour = Duration::from_secs(3600);
        let choosing = Choosing {
            has_all,
            most_gas: u64::MAX,
            time: Some(TimeLimits {
                end: Instant::now() + hour,
                each: hour,
                urgent: Arc::new(AtomicUsize::new(0)),
            }),
            extra_data: wanted.extra_data.clone(),
        };
        let made = parent
            .clone()
            .build(config, &attributes, &body.transactions, choosing)
            .map_err(|error| format!("{error:?}"))?;
        if made.header.hash != wanted.hash {
            return Err(format!("{:?} instead of {wanted:?}", made.header));
        }
        if made.transactions != body.transactions {
            return Err("it has other transactions".to_string());
        }
    }
    Ok(true)
}

/// What to do with each valid block, after running it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Then {
    Nothing,
    /// Run it again from what it needs of the state.
    Witness,
    /// Run it by its access list too.
    Together,
    /// Make it again.
    Build,
    /// Make one from its transactions that is ready in time, with as many as fit.
    BuildInTime,
}

/// In the names of tests whose witnesses have more than they need, or something wrong with
/// them, on purpose.
const CHANGED: [&str; 2] = [
    "test_witness_validation_",
    "test_witness_headers_extra_unused",
];

fn run_one(
    name: &str,
    test: &Json,
    network: &str,
    mut config: Config,
    then: Then,
) -> Result<usize, String> {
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
    let flat = Watched::new(&mut state)?;

    let mut built = 0;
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
        let proof = match entry.get("dependencyProof") {
            Some(_) => Some(bytes(entry, "dependencyProof")?),
            None => None,
        };
        match (import(&config, &heads, &block, proof.as_deref()), expected) {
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
                if then == Then::Build || then == Then::BuildInTime {
                    let in_time = then == Then::BuildInTime;
                    let parent = &heads[&head.header.parent_hash];
                    let is_built = check_build(&config, parent, &block, &head.header, in_time)
                        .map_err(|why| format!("making block {i}: {why}"))?;
                    built += is_built as usize;
                }
                if then == Then::Together {
                    together::check(&config, &heads[&head.header.parent_hash], &block)
                        .map_err(|why| format!("block {i} is {why}"))?;
                }
                if then == Then::Witness {
                    let mut expected = entry.get("executionWitness");
                    if CHANGED.iter().any(|part| name.contains(part)) {
                        expected = None;
                    }
                    check_witness(&config, &heads, &block, &head, expected)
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
    flat.end()?;
    Ok(built)
}

/// Runs the tests of a file.
pub fn run(contents: &Json, bogota: Rules, then: Then, report: &mut Report) {
    for (name, test) in contents.members() {
        let network = match (test.get("network"), test.get("blocks")) {
            (Some(Json::Text(network)), Some(_)) => network,
            _ => {
                report.skip("not a blockchain test");
                continue;
            }
        };
        match config(test, network, bogota) {
            Some(config) => match run_one(name, test, network, config, then) {
                Ok(0) if then == Then::Build || then == Then::BuildInTime => {
                    report.skip("no block to make")
                }
                result => report.check(name, result.map(|_| ())),
            },
            None => report.skip(&format!("network {network}")),
        }
    }
}
