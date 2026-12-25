// The methods of JSON-RPC for users.

use std::time::Instant;

use chain::{Body, Built, Header, Rules, decode_block};
use chain::{encode_unsigned, next_base_fee, transaction_hash};
use evm::{Address, Fork, Hash, Witness};
use hashes::keccak256;
use json::{Json, to_hex};
use rlp::{put_bytes, put_list};
use u256::U256;

use crate::answer::{
    Answer, Failure, broken, client_name, fail, parameter, to_address, to_bytes, to_hash,
    to_number, to_wide, wrong,
};
use crate::blobs::Sidecar;
use crate::blocks::Known;
use crate::calls::{call, create_access_list, estimate, read_request};
use crate::events::{answer_filters, wanted_by_filter};
use crate::forks::{capabilities, show_config};
use crate::node::Node;
use crate::pages::{Page, Plan, good_tip};
use crate::parity::answer_traces;
use crate::show;
use crate::show::{View, data, object, quantity, text, wide};
use crate::simulate::simulate;
use crate::trace::{trace_call, trace_transaction, trace_whole_block};

/// How many blocks can be read for the logs in one answer.
const MOST_SEARCHED: usize = 20_000;
/// How many names of nodes wait at most until they are called.
const MOST_TO_CALL: usize = 100;
const MOST_FEE_BLOCKS: u64 = 1024;
const MOST_PERCENTILES: usize = 100;
const MOST_PROOFS: usize = 1024;
const MOST_VALUES: usize = 1024;
/// How many of the newest blocks show which tip is enough.
const TIP_BLOCKS: u64 = 20;
/// One percent, in the units of `percentile`.
const PERCENT: u64 = 1_000_000;

// Finding blocks.

/// The block that a parameter names, if there is such a block.
fn find_block(node: &Node, value: Option<&Json>) -> Result<Option<Hash>, Failure> {
    let name = match value {
        None | Some(Json::Null) => return Ok(Some(node.head)),
        Some(Json::Text(name)) => name.as_str(),
        Some(value) => {
            if let Some(hash) = value.get("blockHash") {
                let hash = to_hash(hash)?;
                return Ok(node.block(&hash).map(|_| hash));
            }
            return match value.get("blockNumber") {
                Some(number) => find_block(node, Some(&text(number.text().unwrap_or("")))),
                None => Err(wrong("the block")),
            };
        }
    };
    let chosen = match name {
        "latest" | "pending" => node.head,
        "earliest" => node.first,
        "safe" => node.safe,
        "finalized" => node.finalized,
        _ => {
            if name.len() == 66 {
                let hash = to_hash(&text(name))?;
                return Ok(node.block(&hash).map(|_| hash));
            }
            let number = to_number(&text(name))?;
            return Ok(node.at_number(number));
        }
    };
    // The consensus layer may not have named the last two yet.
    Ok(node.block(&chosen).map(|_| chosen))
}

/// The same for a question that has no answer without the block.
pub fn need_block(node: &Node, value: Option<&Json>) -> Result<Hash, Failure> {
    match find_block(node, value)? {
        Some(hash) => Ok(hash),
        None => Err(fail(-32000, "this block isn't known")),
    }
}

pub fn no_state() -> Failure {
    fail(-32000, "the state after this block isn't kept")
}

fn no_access_list() -> Failure {
    fail(-32001, "this block isn't known or has no access list")
}

pub fn no_receipts() -> Failure {
    fail(-32000, "the receipts of this block weren't kept")
}

/// Nobody gets to see this, since whoever asks then says why.
fn stopped() -> Failure {
    fail(-32000, "stopped")
}

/// What is in a block, and its encoding.
pub fn read_block(node: &mut Node, hash: &Hash) -> Result<Option<(Body, Vec<u8>)>, Failure> {
    if node.must_stop() {
        return Err(stopped());
    }
    let stored = node.body(hash).map_err(broken)?;
    let known = match node.block(hash) {
        Some(known) => known,
        None => return Ok(None),
    };
    let block = match stored {
        Some(stored) => stored.block,
        None => show::first_block(&known.header, known.fork),
    };
    match decode_block(&block) {
        Ok(body) => Ok(Some((body, block))),
        Err(_) => Err(broken(String::from("a block on disk is damaged"))),
    }
}

/// One of a block's uncles, if it has so many.
fn show_ommer(node: &mut Node, hash: &Hash, index: usize) -> Answer {
    let (body, _) = match read_block(node, hash)? {
        Some(found) => found,
        None => return Ok(Json::Null),
    };
    let raw = match body.ommers.get(index) {
        Some(raw) => raw,
        None => return Ok(Json::Null),
    };
    match Header::decode(raw, &node.config) {
        Ok((header, rules)) => Ok(show::ommer(View::of(&header, &rules))),
        Err(_) => Err(broken(String::from("a block on disk is damaged"))),
    }
}

// Accounts.

/// Reads something of an account after a block.
fn account(node: &mut Node, method: &str, parameters: &[Json]) -> Answer {
    let address = to_address(parameter(parameters, 0, "the address")?)?;
    let is_slot = method == "eth_getStorageAt";
    let mut key = u256::ZERO;
    if is_slot {
        key = to_wide(parameter(parameters, 1, "the slot")?, "the slot")?;
    }
    let place = if is_slot { 2 } else { 1 };
    let at = parameters.get(place);
    if method == "eth_getTransactionCount" && at.and_then(Json::text) == Some("pending") {
        return Ok(quantity(node.next_nonce(&address).ok_or(no_state())?));
    }
    let hash = need_block(node, at)?;
    let state = node.state(&hash).ok_or(no_state())?;
    Ok(match method {
        "eth_getBalance" => wide(&state.balance(&address)),
        "eth_getTransactionCount" => quantity(state.nonce(&address)),
        "eth_getCode" => {
            let place = state.code_of(&address);
            data(&state.code(place).bytes)
        }
        _ => data(&state.slot(&address, &key).to_be_bytes()),
    })
}

/// Reads many slots of many accounts at once.
fn storage_values(node: &mut Node, parameters: &[Json]) -> Answer {
    let wanted = parameter(parameters, 0, "the slots")?.members();
    let mut count = 0;
    for (_, slots) in wanted {
        count += slots.items().len();
    }
    if count == 0 || count > MOST_VALUES {
        return Err(wrong("from one to 1024 slots"));
    }
    let hash = need_block(node, parameters.get(1))?;
    let state = node.state(&hash).ok_or(no_state())?;
    let mut out = Vec::with_capacity(wanted.len());
    for (address, slots) in wanted {
        let address = to_address(&text(address))?;
        let mut values = Vec::with_capacity(slots.items().len());
        for slot in slots.items() {
            let value = state.slot(&address, &to_wide(slot, "a slot")?);
            values.push(data(&value.to_be_bytes()));
        }
        out.push((json::to_hex(&address), Json::List(values)));
    }
    Ok(Json::Object(out))
}

fn damaged(problem: trie::TrieError) -> Failure {
    broken(format!("the state is damaged: {problem:?}"))
}

/// An account with the nodes of the tries that prove it.
fn proof(node: &mut Node, parameters: &[Json]) -> Answer {
    let address = to_address(parameter(parameters, 0, "the address")?)?;
    let slots = match parameters.get(1) {
        Some(slots) => slots.items(),
        None => &[],
    };
    if slots.len() > MOST_PROOFS {
        return Err(wrong("too many slots"));
    }
    let hash = need_block(node, parameters.get(2))?;
    let state = node.state(&hash).ok_or(no_state())?;
    let (root, nodes) = state.prove_account(&address).map_err(damaged)?;
    let mut shown = Vec::with_capacity(slots.len());
    for slot in slots {
        let key = to_wide(slot, "a slot")?;
        let value = state.slot(&address, &key);
        // The key comes back in the form in which it was asked for.
        let is_whole = slot.text().unwrap_or("").len() > 34;
        shown.push(object(vec![
            (
                "key",
                if is_whole {
                    data(&key.to_be_bytes())
                } else {
                    wide(&key)
                },
            ),
            ("value", wide(&value)),
            (
                "proof",
                show::list_of_data(&state.prove_slot(&root, &key).map_err(damaged)?),
            ),
        ]));
    }
    // Zeros tell an account that isn't there from an empty one.
    let is_there = state.exists(&address);
    Ok(object(vec![
        ("address", data(&address)),
        ("accountProof", show::list_of_data(&nodes)),
        ("balance", wide(&state.balance(&address))),
        (
            "codeHash",
            if is_there {
                data(&state.code_hash(&address))
            } else {
                data(&[0; 32])
            },
        ),
        ("nonce", quantity(state.nonce(&address))),
        ("storageHash", data(if is_there { &root } else { &[0; 32] })),
        ("storageProof", Json::List(shown)),
    ]))
}

// Transactions and receipts.

/// The encoding of a transaction in the chain or in the pool.
fn raw_transaction(node: &mut Node, hash: &Hash) -> Result<Option<Vec<u8>>, Failure> {
    match node.find_transaction(hash) {
        Some((block, index)) => match read_block(node, &block)? {
            Some((body, _)) => Ok(body.transactions.get(index).cloned()),
            None => Ok(None),
        },
        None => Ok(node.waiting_transaction(hash).map(|raw| raw.to_vec())),
    }
}

/// What a block has read and changed, encoded, or nothing if there was no such
/// list yet.
fn access_list_of(node: &mut Node, hash: &Hash) -> Result<Option<Vec<u8>>, Failure> {
    let stored = node.body(hash).map_err(broken)?;
    Ok(match node.block(hash) {
        Some(known) if known.fork >= Fork::Amsterdam => Some(match stored {
            Some(stored) => stored.access_list,
            // The first block has run nothing.
            None => vec![0xc0],
        }),
        _ => None,
    })
}

/// A block's witness, in the form that geth gives it and `stateless` takes.
fn witness(node: &mut Node, hash: &Hash) -> Answer {
    let witness = find_witness(node, hash)?;
    Ok(object(vec![
        ("headers", show::list_of_data(&witness.headers)),
        ("codes", show::list_of_data(&witness.codes)),
        ("state", show::list_of_data(&witness.nodes)),
        ("keys", Json::List(Vec::new())),
    ]))
}

/// The same encoded, as geth gives it to the consensus layer.
pub fn encoded_witness(node: &mut Node, hash: &Hash) -> Result<Vec<u8>, Failure> {
    let mut witness = find_witness(node, hash)?;
    witness.codes.sort();
    witness.nodes.sort();
    let mut fields = Vec::new();
    put_list(&mut fields, &witness.headers.concat());
    for part in [witness.codes, witness.nodes, Vec::new()] {
        let mut items = Vec::new();
        for bytes in &part {
            put_bytes(&mut items, bytes);
        }
        put_list(&mut fields, &items);
    }
    let mut out = Vec::new();
    put_list(&mut out, &fields);
    Ok(out)
}

fn find_witness(node: &mut Node, hash: &Hash) -> Result<Witness, Failure> {
    let parent = match node.block(hash) {
        Some(known) => known.header.parent_hash,
        None => return Err(no_state()),
    };
    let (_, bytes) = read_block(node, hash)?.ok_or(no_state())?;
    if *hash == node.first {
        return Err(fail(-32000, "the first block has no witness"));
    }
    match node.witness(&parent, &bytes) {
        Ok(Some(witness)) => Ok(witness),
        Ok(None) => Err(no_state()),
        Err(error) => Err(broken(format!("the block can't run again: {error:?}"))),
    }
}

/// How far a node is that is behind.
pub fn progress(node: &Node) -> Json {
    object(vec![
        ("startingBlock", quantity(0)),
        ("currentBlock", quantity(node.head_header().number)),
        ("highestBlock", quantity(node.highest)),
    ])
}

/// What other nodes can know of this one, with the same names as in geth.
fn node_info(node: &Node) -> Json {
    let name = |name: &Option<String>| match name {
        Some(name) => text(name),
        None => Json::Null,
    };
    let mut out = vec![
        ("enode", name(&node.enode)),
        ("enr", name(&node.record)),
        ("name", Json::Text(client_name())),
    ];
    let head = &node.head_header().hash;
    let eth = object(vec![
        ("network", Json::Number(format!("{}", node.config.chain_id))),
        ("genesis", data(&node.first)),
        ("head", data(head)),
    ]);
    out.push(("protocols", object(vec![("eth", eth)])));
    if let Some((key, address, _)) = node.enode.as_deref().and_then(p2p::eth::read_enode) {
        let id = to_hex(&keccak256(&key));
        out.push(("id", text(&id[2..])));
        out.push(("listenAddr", text(address)));
        if let Ok(address) = address.parse::<std::net::SocketAddr>() {
            let port = || Json::Number(format!("{}", address.port()));
            out.push(("ip", Json::Text(format!("{}", address.ip()))));
            let ports = object(vec![("discovery", port()), ("listener", port())]);
            out.push(("ports", ports));
        }
    }
    object(out)
}

/// The last blocks that this node found invalid, the newest first.
fn bad_blocks(node: &Node) -> Answer {
    let mut out = Vec::new();
    for bytes in node.bad_blocks.iter().rev() {
        let body = match decode_block(bytes) {
            Ok(body) => body,
            Err(_) => continue,
        };
        // One with a header that can't be read has nothing to show.
        if let Ok((header, rules)) = Header::decode(&body.header, &node.config) {
            let block = show::block(View::of(&header, &rules), &body, bytes.len(), true);
            out.push(object(vec![
                ("block", block),
                ("hash", data(&header.hash)),
                ("rlp", data(bytes)),
            ]));
        }
    }
    Ok(Json::List(out))
}

pub fn rules(node: &Node, header: &Header) -> Result<Rules, Failure> {
    let config = &node.config;
    match config.rules_of(header.number, header.timestamp, &header.difficulty) {
        Some(rules) => Ok(rules),
        None => Err(fail(-32000, "no fork is known for this block")),
    }
}

/// A block that this node knows, with what show.rs needs of it.
fn view<'a>(node: &Node, known: &'a Known) -> Result<View<'a>, Failure> {
    Ok(View::of(&known.header, &rules(node, &known.header)?))
}

// Logs.

/// Which logs somebody wants.
pub struct LogFilter {
    /// Any of these, or all if there are none.
    addresses: Vec<Address>,
    /// For each place, any of these, or all if there are none.
    topics: Vec<Vec<Hash>>,
}

/// One value or a list of them. Nothing stands for any.
fn one_or_more(value: &Json) -> Vec<&Json> {
    match value {
        Json::Null => Vec::new(),
        Json::List(items) => items.iter().collect(),
        value => vec![value],
    }
}

pub fn read_log_filter(value: &Json) -> Result<LogFilter, Failure> {
    let mut filter = LogFilter {
        addresses: Vec::new(),
        topics: Vec::new(),
    };
    if let Some(address) = value.get("address") {
        for address in one_or_more(address) {
            filter.addresses.push(to_address(address)?);
        }
    }
    if let Some(topics) = value.get("topics") {
        for place in topics.items() {
            let mut any = Vec::new();
            for topic in one_or_more(place) {
                any.push(to_hash(topic)?);
            }
            filter.topics.push(any);
        }
    }
    if filter.topics.len() > 4 {
        return Err(wrong("a log has at most four topics"));
    }
    Ok(filter)
}

impl LogFilter {
    pub fn fits(&self, log: &evm::Log) -> bool {
        if !self.addresses.is_empty() && !self.addresses.contains(&log.address) {
            return false;
        }
        if self.topics.len() > log.topics.len() {
            return false;
        }
        for (any, topic) in self.topics.iter().zip(&log.topics) {
            if !any.is_empty() && !any.contains(topic) {
                return false;
            }
        }
        true
    }

    /// Whether a block with this bloom filter may have such logs.
    pub fn may_be_in(&self, bloom: &[u8]) -> bool {
        let has = |item: &[u8]| {
            let mut own = vec![0u8; 256];
            chain::add_to_bloom(&mut own, item);
            let mut i = 0;
            while i < 256 {
                if own[i] & bloom[i] != own[i] {
                    return false;
                }
                i += 1;
            }
            true
        };
        if !self.addresses.is_empty() && !self.addresses.iter().any(|address| has(address)) {
            return false;
        }
        for any in &self.topics {
            if !any.is_empty() && !any.iter().any(|topic| has(topic)) {
                return false;
            }
        }
        true
    }
}

/// The blocks that a search is about, as their first and last numbers or one
/// hash.
fn range(node: &mut Node, value: &Json) -> Result<Vec<Hash>, Failure> {
    if let Some(hash) = value.get("blockHash") {
        if value.get("fromBlock").is_some() || value.get("toBlock").is_some() {
            return Err(wrong("either a block or a range"));
        }
        let hash = to_hash(hash)?;
        return match node.block(&hash) {
            Some(_) => Ok(vec![hash]),
            None => Err(fail(-32000, "this block isn't known")),
        };
    }
    let last = node.head_header().number;
    let number = |name: &str| -> Result<u64, Failure> {
        match value.get(name) {
            None | Some(Json::Null) => Ok(last),
            Some(value) => {
                let is_name = !value.text().unwrap_or("").starts_with("0x");
                if is_name {
                    let hash = need_block(node, Some(value))?;
                    return Ok(node.block(&hash).map_or(last, |known| known.header.number));
                }
                to_number(value)
            }
        }
    };
    let (from, to) = (number("fromBlock")?, number("toBlock")?);
    if from > to {
        return Err(wrong("the range ends before it starts"));
    }
    if to > last {
        return Err(wrong("the range goes past the newest block"));
    }
    let mut out = Vec::new();
    let mut at = from;
    while at <= to {
        if node.must_stop() {
            return Err(stopped());
        }
        if let Some(hash) = node.at_number(at) {
            out.push(hash);
        }
        at += 1;
    }
    Ok(out)
}

/// The blocks that may have the logs somebody wants. Their blooms say so.
fn plan_logs(node: &mut Node, value: &Json) -> Result<Plan, Failure> {
    let filter = read_log_filter(value)?;
    let until = Instant::now() + node.patience;
    let mut pages = Vec::new();
    for hash in range(node, value)? {
        if node.must_stop() {
            return Err(stopped());
        }
        match node.block(&hash) {
            Some(known) if known.header.gas_used == 0 => continue,
            Some(known) if filter.may_be_in(&known.header.logs_bloom) => {}
            _ => continue,
        }
        if pages.len() >= MOST_SEARCHED {
            return Err(fail(-32005, "too many blocks to search"));
        }
        pages.extend(Page::find(node, &hash)?);
    }
    Ok(Plan::Logs {
        pages,
        filter,
        until,
    })
}

// Fees.

/// The newest blocks, whose tips show which one is enough.
fn newest(node: &mut Node) -> Result<Vec<Page>, Failure> {
    let last = node.head_header().number;
    let mut pages = Vec::new();
    for back in 0..TIP_BLOCKS {
        let number = match last.checked_sub(back) {
            Some(number) => number,
            None => break,
        };
        if let Some(hash) = node.at_number(number) {
            pages.extend(Page::find(node, &hash)?);
        }
    }
    Ok(pages)
}

/// A transaction to sign, with everything that its sender has left out.
fn fill(node: &mut Node, parameters: &[Json]) -> Answer {
    let wanted = parameter(parameters, 0, "the transaction")?;
    let (call, at, _, fork) = read_request(node, &parameters[..1])?;
    let mut transaction = call.transaction;
    let sender = transaction.sender;
    transaction.nonce = match call.nonce {
        Some(nonce) => nonce,
        None => match node.next_nonce(&sender) {
            Some(nonce) => nonce,
            None => node.state(&at).ok_or(no_state())?.nonce(&sender),
        },
    };
    if transaction.kind == 3 && wanted.get("maxFeePerBlobGas").is_none() {
        let price = next_blob_base_fee(node, &node.head_header().clone())?;
        transaction.max_blob_fee = price.wrapping_add(&price);
    }
    let has_price = wanted.get("gasPrice").is_some();
    if !has_price {
        let tip = match wanted.get("maxPriorityFeePerGas") {
            Some(tip) => to_wide(tip, "maxPriorityFeePerGas")?,
            None => good_tip(&newest(node)?, Instant::now() + node.patience)?,
        };
        transaction.max_priority_fee = tip;
        if wanted.get("maxFeePerGas").is_none() {
            let base_fee = next_base_fee(node.head_header()).unwrap_or(u256::ZERO);
            let twice = base_fee.wrapping_add(&base_fee);
            transaction.max_fee = twice.wrapping_add(&tip);
        } else if transaction.max_fee < tip {
            return Err(fail(
                -32000,
                "maxFeePerGas is less than maxPriorityFeePerGas",
            ));
        }
    }
    if call.gas.is_none() {
        transaction.gas = to_number(&estimate(node, &parameters[..1])?)?;
    }
    let raw = encode_unsigned(&transaction);
    let hash = transaction_hash(&raw, fork);
    let shown = show::transaction_parts(fork, &transaction, &hash, &[u256::ZERO; 3], None);
    Ok(object(vec![
        ("raw", data(&raw)),
        ("tx", shown.unwrap_or(Json::Null)),
    ]))
}

/// The price of blob gas in the block after this one, if that has the same
/// rules.
fn next_blob_base_fee(node: &Node, header: &Header) -> Result<U256, Failure> {
    let rules = rules(node, header)?;
    let excess = rules.excess_blob_gas(
        header.excess_blob_gas,
        header.blob_gas_used,
        &header.base_fee,
    );
    Ok(rules.blob_base_fee(excess))
}

/// A part of a whole as a decimal number.
fn ratio(part: u64, whole: u64) -> Json {
    if whole == 0 || part == 0 {
        return Json::Number(String::from("0"));
    }
    if part >= whole {
        return Json::Number(String::from("1"));
    }
    // Enough of them for the nearest floating-point number to be the right one.
    let mut text = String::from("0.");
    let mut left = part as u128;
    for _ in 0..30 {
        left *= 10;
        text.push_str(&format!("{}", left / whole as u128));
        left %= whole as u128;
    }
    Json::Number(String::from(text.trim_end_matches('0')))
}

/// A number from 0 to 100, in millionths of a percent.
fn percentile(value: &Json) -> Option<u64> {
    let text = match value {
        Json::Number(text) => text.as_str(),
        _ => return None,
    };
    let (whole, part) = match text.split_once('.') {
        Some(parts) => parts,
        None => (text, ""),
    };
    let whole: u64 = whole.parse().ok()?;
    let mut out = if whole <= 100 { whole } else { return None };
    for i in 0..6 {
        let digit = match part.as_bytes().get(i) {
            Some(digit @ b'0'..=b'9') => (digit - b'0') as u64,
            None => 0,
            _ => return None,
        };
        out = out * 10 + digit;
    }
    if out > 100 * PERCENT { None } else { Some(out) }
}

/// For each share of a block's gas, the tip that so much of it paid at most.
pub fn rewards(sorted: &[(U256, u64)], percentiles: &[u64]) -> Json {
    let mut whole = 0;
    for (_, gas) in sorted {
        whole += gas;
    }
    let mut out = Vec::with_capacity(percentiles.len());
    for share in percentiles {
        let wanted = (whole as u128 * *share as u128 / (100 * PERCENT) as u128) as u64;
        let mut sum = 0;
        let mut tip = u256::ZERO;
        for (next, gas) in sorted {
            tip = *next;
            sum += gas;
            if sum >= wanted {
                break;
            }
        }
        out.push(wide(&tip));
    }
    Json::List(out)
}

/// What stands for a question about these blocks.
fn fees_name(newest: &Hash, count: u64, percentiles: &[u64]) -> Hash {
    let mut bytes = newest.to_vec();
    bytes.extend_from_slice(&count.to_be_bytes());
    for value in percentiles {
        bytes.extend_from_slice(&value.to_be_bytes());
    }
    keccak256(&bytes)
}

fn plan_fees(node: &mut Node, parameters: &[Json]) -> Result<Plan, Failure> {
    let until = Instant::now() + node.patience;
    let count = match parameter(parameters, 0, "the count")? {
        Json::Number(text) => text.parse().map_err(|_| wrong("the count"))?,
        value => to_number(value)?,
    };
    let newest = need_block(node, parameters.get(1))?;
    let mut percentiles = Vec::new();
    if let Some(values) = parameters.get(2) {
        for value in values.items() {
            let next = percentile(value).ok_or(wrong("a percentile"))?;
            if percentiles.last().is_some_and(|last| *last > next) {
                return Err(wrong("the percentiles aren't sorted"));
            }
            percentiles.push(next);
        }
    }
    if percentiles.len() > MOST_PERCENTILES {
        return Err(wrong("too many percentiles"));
    }
    let last = match node.block(&newest) {
        Some(known) => known.header.number,
        None => 0,
    };
    let count = if count > MOST_FEE_BLOCKS {
        MOST_FEE_BLOCKS
    } else {
        count
    };
    let count = if count > last + 1 { last + 1 } else { count };
    if count == 0 {
        return Ok(Plan::Ready(object(vec![
            ("oldestBlock", quantity(0)),
            ("gasUsedRatio", Json::Null),
        ])));
    }

    let name = fees_name(&newest, count, &percentiles);
    if let Some(text) = node.desk().fees(&name) {
        return Ok(Plan::Ready(Json::Written(text)));
    }
    let first = last + 1 - count;
    let (mut base_fees, mut blob_fees) = (Vec::new(), Vec::new());
    let (mut ratios, mut blob_ratios, mut pages) = (Vec::new(), Vec::new(), Vec::new());
    let mut number = first;
    while number <= last {
        let hash = match node.at_number(number) {
            Some(hash) => hash,
            None => return Err(fail(-32000, "this block isn't known")),
        };
        let header = match node.block(&hash) {
            Some(known) => known.header.clone(),
            None => return Err(fail(-32000, "this block isn't known")),
        };
        let rules = rules(node, &header)?;
        base_fees.push(wide(&header.base_fee));
        blob_fees.push(wide(&rules.blob_base_fee(header.excess_blob_gas)));
        ratios.push(ratio(header.gas_used, header.gas_limit));
        blob_ratios.push(ratio(
            header.blob_gas_used,
            rules.blob_max * chain::BLOB_GAS,
        ));
        if !percentiles.is_empty() {
            pages.extend(Page::find(node, &hash)?);
        }
        if number == last {
            let next = next_base_fee(&header).unwrap_or(u256::ZERO);
            base_fees.push(wide(&next));
            blob_fees.push(wide(&next_blob_base_fee(node, &header)?));
        }
        number += 1;
    }
    let members = vec![
        ("oldestBlock", quantity(first)),
        ("baseFeePerGas", Json::List(base_fees)),
        ("gasUsedRatio", Json::List(ratios)),
        ("baseFeePerBlobGas", Json::List(blob_fees)),
        ("blobGasUsedRatio", Json::List(blob_ratios)),
    ];
    if percentiles.is_empty() {
        return Ok(Plan::Ready(object(members)));
    }
    Ok(Plan::Fees {
        name,
        members,
        pages,
        percentiles,
        until,
    })
}

// Transactions that wait.

/// The waiting transactions of one account or of all, in two groups: those that
/// can go into a block, and those that miss one before them. As in other clients,
/// those of type 3 aren't shown, since they have a pool of their own there.
fn pool_content(node: &mut Node, only: Option<Address>) -> Answer {
    let fork = rules(node, node.head_header())?.fork;
    // By the sender, with the transactions by their nonces.
    let mut groups = [Vec::new(), Vec::new()];
    for (sender, nonce, is_blocked, raw) in node.pool_content() {
        if only.is_some_and(|only| only != sender) || raw[0] == 3 {
            continue;
        }
        let shown = show::transaction(&raw, fork, None).unwrap_or(Json::Null);
        let member = (format!("{nonce}"), shown);
        let group: &mut Vec<(Address, Vec<(String, Json)>)> = &mut groups[is_blocked as usize];
        match group.last_mut() {
            Some((last, members)) if *last == sender => members.push(member),
            _ => group.push((sender, vec![member])),
        }
    }
    let mut out = Vec::with_capacity(2);
    for (name, group) in ["pending", "queued"].into_iter().zip(groups) {
        let mut members = Vec::with_capacity(group.len());
        for (sender, transactions) in group {
            if only.is_some() {
                members = transactions;
            } else {
                members.push((show::address(&sender), Json::Object(transactions)));
            }
        }
        out.push((name, Json::Object(members)));
    }
    Ok(object(out))
}

/// A number in base 10.
fn decimal(mut value: U256) -> String {
    let ten = U256::from_u64(10);
    let mut digits = Vec::new();
    loop {
        let (rest, digit) = value.div_rem(&ten);
        digits.push(b'0' + digit.saturating_u64() as u8);
        value = rest;
        if value.is_zero() {
            break;
        }
    }
    digits.iter().rev().map(|digit| *digit as char).collect()
}

/// The waiting transactions of all accounts as short lines for people.
fn inspect_pool(node: &mut Node) -> Answer {
    let content = pool_content(node, None)?;
    let mut out = Vec::new();
    for (name, group) in content.members() {
        let mut accounts = Vec::new();
        for (sender, transactions) in group.members() {
            let mut lines = Vec::new();
            for (nonce, shown) in transactions.members() {
                let number = |name: &str| -> Result<U256, Failure> {
                    match shown.get(name) {
                        Some(value) => to_wide(value, name),
                        None => Ok(u256::ZERO),
                    }
                };
                let line = format!(
                    "{}: {} wei + {} gas × {} wei",
                    match shown.get("to").and_then(Json::text) {
                        Some(to) => show::address(&to_address(&text(to))?),
                        None => String::from("contract creation"),
                    },
                    decimal(number("value")?),
                    decimal(number("gas")?),
                    decimal(number("gasPrice")?),
                );
                lines.push((nonce.clone(), Json::Text(line)));
            }
            accounts.push((sender.clone(), Json::Object(lines)));
        }
        out.push((name.clone(), Json::Object(accounts)));
    }
    Ok(Json::Object(out))
}

fn pool_status(node: &mut Node) -> Answer {
    let mut counts = [0, 0];
    for (_, _, is_blocked, _) in node.pool_content() {
        counts[is_blocked as usize] += 1;
    }
    Ok(object(vec![
        ("pending", quantity(counts[0])),
        ("queued", quantity(counts[1])),
    ]))
}

// Blocks for tests.

/// Makes a block as somebody says, from a list of transactions, or else from those
/// that wait.
fn build_for_tests(
    node: &mut Node,
    parent: &Hash,
    parameters: &[Json],
) -> Result<(Built, Sidecar), Failure> {
    let value = parameter(parameters, 0, "the attributes")?;
    let header = match node.block(parent) {
        Some(known) => known.header,
        None => return Err(fail(-32000, "this block isn't known")),
    };
    // Which version it is shows in its fields.
    let version = if value.get("slotNumber").is_some() {
        4
    } else if value.get("parentBeaconBlockRoot").is_some() {
        3
    } else if value.get("withdrawals").is_some() {
        2
    } else {
        1
    };
    let wanted = engine::read_attributes(&node.config, version, value, &header)?;
    let transactions = match parameters.get(1) {
        None | Some(Json::Null) => None,
        Some(list) => {
            let mut all = Vec::with_capacity(list.items().len());
            for raw in list.items() {
                all.push(to_bytes(raw, "a transaction")?);
            }
            Some(all)
        }
    };
    let extra_data = match parameters.get(2) {
        None | Some(Json::Null) => Vec::new(),
        Some(extra_data) => to_bytes(extra_data, "the extra data")?,
    };
    if extra_data.len() > 32 {
        return Err(wrong("the extra data is too long"));
    }
    node.build_on(parent, &wanted, transactions.as_deref(), extra_data)
        .map_err(broken)
}

/// Methods that let somebody make any block, which only a node for tests should
/// have.
fn for_tests(node: &mut Node, method: &str, parameters: &[Json]) -> Answer {
    match method {
        "testing_buildBlockV1" => {
            let parent = to_hash(parameter(parameters, 0, "the parent")?)?;
            let (built, blobs) = build_for_tests(node, &parent, &parameters[1..])?;
            Ok(show::payload(6, &built, &blobs))
        }
        _ => {
            let parent = node.head;
            let (built, _) = build_for_tests(node, &parent, parameters)?;
            Ok(data(&node.commit(&built).map_err(broken)?))
        }
    }
}

// All methods.

/// The block that the first parameter names, by its hash or its number.
fn named(node: &Node, method: &str, parameters: &[Json]) -> Result<Option<Hash>, Failure> {
    let value = parameter(parameters, 0, "the block")?;
    if method.contains("Hash") {
        let hash = to_hash(value)?;
        Ok(node.block(&hash).map(|_| hash))
    } else {
        find_block(node, Some(value))
    }
}

/// The header of a block that the node knows.
pub fn show_header(node: &Node, hash: &Hash) -> Result<Option<Json>, Failure> {
    Ok(match node.block(hash) {
        Some(known) => Some(object(show::header(view(node, &known)?))),
        None => None,
    })
}

/// A transaction that waits for a block.
pub fn show_waiting(node: &Node, hash: &Hash) -> Result<Option<Json>, Failure> {
    let fork = rules(node, node.head_header())?.fork;
    Ok(node
        .waiting_transaction(hash)
        .and_then(|raw| show::transaction(raw, fork, None)))
}

/// The first step for what is mostly work without the node, or nothing for other methods.
pub fn plan(node: &mut Node, method: &str, parameters: &[Json]) -> Option<Result<Plan, Failure>> {
    Some(match method {
        "eth_getBlockByNumber" | "eth_getBlockByHash" => {
            let is_whole = matches!(parameters.get(1), Some(Json::Bool(true)));
            let hash = named(node, method, parameters);
            plan_page(node, hash, |page| Plan::Block { page, is_whole })
        }
        "eth_getBlockReceipts" => {
            let hash = find_block(node, parameters.first());
            plan_page(node, hash, Plan::Receipts)
        }
        "eth_getTransactionByBlockNumberAndIndex" | "eth_getTransactionByBlockHashAndIndex" => {
            let index = parameter(parameters, 1, "the index").and_then(to_number);
            let hash = named(node, method, parameters);
            match index {
                Ok(index) => plan_page(node, hash, |page| Plan::Transaction {
                    page,
                    index: index as usize,
                }),
                Err(failure) => Err(failure),
            }
        }
        "eth_getTransactionByHash" | "eth_getTransactionReceipt" => {
            plan_named(node, parameters, method == "eth_getTransactionReceipt")
        }
        "eth_getLogs" => match parameter(parameters, 0, "the filter") {
            Ok(filter) => plan_logs(node, filter),
            Err(failure) => Err(failure),
        },
        "eth_getFilterLogs" => match wanted_by_filter(node, parameters) {
            Ok(request) => plan_logs(node, &request),
            Err(failure) => Err(failure),
        },
        "eth_feeHistory" => plan_fees(node, parameters),
        "eth_gasPrice" => {
            let base_fee = next_base_fee(node.head_header()).unwrap_or(u256::ZERO);
            plan_price(node, base_fee)
        }
        "eth_maxPriorityFeePerGas" => plan_price(node, u256::ZERO),
        _ => return None,
    })
}

fn plan_price(node: &mut Node, base_fee: U256) -> Result<Plan, Failure> {
    Ok(Plan::Price {
        base_fee,
        pages: newest(node)?,
        until: Instant::now() + node.patience,
    })
}

/// What to do with a block, if there is such a one.
fn plan_page(
    node: &mut Node,
    hash: Result<Option<Hash>, Failure>,
    make: impl FnOnce(Page) -> Plan,
) -> Result<Plan, Failure> {
    let page = match hash? {
        Some(hash) => Page::find(node, &hash)?,
        None => None,
    };
    Ok(page.map_or(Plan::Ready(Json::Null), make))
}

/// A transaction by its hash, or its receipt.
fn plan_named(node: &mut Node, parameters: &[Json], is_receipt: bool) -> Result<Plan, Failure> {
    let hash = to_hash(parameter(parameters, 0, "the hash")?)?;
    let mut places = Vec::new();
    for (block, index) in node.may_have(&hash) {
        if let Some(page) = Page::find(node, &block)? {
            places.push((page, index));
        }
    }
    let otherwise = match is_receipt {
        true => None,
        false => show_waiting(node, &hash)?,
    };
    Ok(Plan::Named {
        hash,
        places,
        is_receipt,
        otherwise: otherwise.unwrap_or(Json::Null),
    })
}

pub fn for_users(node: &mut Node, method: &str, parameters: &[Json]) -> Answer {
    match method {
        "web3_clientVersion" => Ok(Json::Text(client_name())),
        "web3_sha3" => {
            let bytes = to_bytes(parameter(parameters, 0, "the data")?, "the data")?;
            Ok(data(&keccak256(&bytes)))
        }
        "rpc_modules" => {
            let mut out = Vec::new();
            for name in [
                "admin", "debug", "engine", "eth", "net", "rpc", "trace", "txpool", "web3",
            ] {
                out.push((name, text("1.0")));
            }
            Ok(object(out))
        }
        "net_version" => Ok(Json::Text(format!("{}", node.config.chain_id))),
        "net_listening" => Ok(Json::Bool(node.enode.is_some())),
        "admin_nodeInfo" => Ok(node_info(node)),
        "admin_peers" => Ok(Json::List(node.peers.iter().map(show::neighbor).collect())),
        "admin_addPeer" => {
            let name = match parameter(parameters, 0, "the name of the node")? {
                Json::Text(name)
                    if p2p::eth::read_enode(name).is_some()
                        || p2p::Record::read_name(name).is_some() =>
                {
                    name.clone()
                }
                _ => return Err(wrong("the name of the node")),
            };
            match &mut node.to_call {
                None => Err(fail(-32000, "started without --listen or --peers")),
                Some(names) if names.len() >= MOST_TO_CALL => {
                    Err(fail(-32000, "too many nodes to call"))
                }
                Some(names) => {
                    names.push(name);
                    Ok(Json::Bool(true))
                }
            }
        }
        // Nethermind has this too, with the same answers.
        "admin_prune" => Ok(text(if node.is_new() {
            "Disabled"
        } else if node.want_copy() {
            "Starting"
        } else {
            "InProgress"
        })),
        "net_peerCount" => Ok(quantity(node.peers.len() as u64)),
        // It has no keys.
        "eth_accounts" => Ok(Json::List(Vec::new())),
        "eth_chainId" => Ok(quantity(node.config.chain_id)),
        "eth_blockNumber" => Ok(quantity(node.head_header().number)),
        "eth_syncing" => Ok(if node.is_behind {
            progress(node)
        } else {
            Json::Bool(false)
        }),
        "eth_getBlockTransactionCountByNumber" | "eth_getBlockTransactionCountByHash" => {
            match named(node, method, parameters)? {
                Some(hash) => match read_block(node, &hash)? {
                    Some((body, _)) => Ok(quantity(body.transactions.len() as u64)),
                    None => Ok(Json::Null),
                },
                None => Ok(Json::Null),
            }
        }
        "eth_getHeaderByNumber" | "eth_getHeaderByHash" => {
            let hash = named(node, method, parameters)?;
            Ok(match hash {
                Some(hash) => show_header(node, &hash)?.unwrap_or(Json::Null),
                None => Json::Null,
            })
        }
        // There are none since the merge.
        "eth_getUncleCountByBlockNumber" | "eth_getUncleCountByBlockHash" => {
            match named(node, method, parameters)? {
                Some(hash) => match read_block(node, &hash)? {
                    Some((body, _)) => Ok(quantity(body.ommers.len() as u64)),
                    None => Ok(Json::Null),
                },
                None => Ok(Json::Null),
            }
        }
        "eth_getUncleByBlockNumberAndIndex" | "eth_getUncleByBlockHashAndIndex" => {
            let index = to_number(parameter(parameters, 1, "the index")?)?;
            match named(node, method, parameters)? {
                Some(hash) => show_ommer(node, &hash, index as usize),
                None => Ok(Json::Null),
            }
        }
        "eth_getRawTransactionByBlockNumberAndIndex"
        | "eth_getRawTransactionByBlockHashAndIndex" => {
            let index = to_number(parameter(parameters, 1, "the index")?)?;
            let found = match named(node, method, parameters)? {
                Some(hash) => read_block(node, &hash)?,
                None => None,
            };
            let raw = found.and_then(|(body, _)| body.transactions.get(index as usize).cloned());
            Ok(raw.map_or(Json::Null, |raw| data(&raw)))
        }
        "eth_newFilter"
        | "eth_newBlockFilter"
        | "eth_newPendingTransactionFilter"
        | "eth_getFilterChanges"
        | "eth_uninstallFilter" => answer_filters(node, method, parameters),
        "eth_subscribe" | "eth_unsubscribe" => {
            Err(fail(-32601, "only a WebSocket can have subscriptions"))
        }
        "eth_getBalance" | "eth_getTransactionCount" | "eth_getCode" | "eth_getStorageAt" => {
            account(node, method, parameters)
        }
        "eth_getStorageValues" => storage_values(node, parameters),
        "eth_getProof" => proof(node, parameters),
        "eth_call" => call(node, parameters),
        "eth_estimateGas" => estimate(node, parameters),
        "eth_createAccessList" => create_access_list(node, parameters),
        "eth_simulateV1" => simulate(node, parameters),
        "eth_fillTransaction" => fill(node, parameters),
        "eth_getBlockAccessList" => {
            // The pending block's isn't known yet.
            let name = parameter(parameters, 0, "the block")?;
            let hash = match find_block(node, Some(name))? {
                Some(hash) if name.text() != Some("pending") => hash,
                _ => return Ok(Json::Null),
            };
            let list = access_list_of(node, &hash)?.ok_or(no_access_list())?;
            show::block_access_list(&list)
                .map_err(|_| broken(String::from("a block on disk is damaged")))
        }
        "debug_getRawBlockAccessList" => {
            let name = parameter(parameters, 0, "the block")?;
            let hash = find_block(node, Some(name))?.ok_or(no_access_list())?;
            let list = access_list_of(node, &hash)?.ok_or(no_access_list())?;
            Ok(data(&list))
        }
        "debug_getBadBlocks" => bad_blocks(node),
        "debug_executionWitness" => {
            let hash = need_block(node, Some(parameter(parameters, 0, "the block")?))?;
            witness(node, &hash)
        }
        "debug_executionWitnessByBlockHash" => {
            let hash = to_hash(parameter(parameters, 0, "the hash")?)?;
            witness(node, &hash)
        }
        "eth_baseFee" => {
            let next = next_base_fee(node.head_header());
            Ok(next.map_or(Json::Null, |price| wide(&price)))
        }
        "eth_blobBaseFee" => Ok(wide(&next_blob_base_fee(node, node.head_header())?)),
        "eth_config" => show_config(node),
        "eth_capabilities" => capabilities(node),
        "txpool_status" => pool_status(node),
        "txpool_inspect" => inspect_pool(node),
        "txpool_content" => pool_content(node, None),
        "txpool_contentFrom" => {
            let sender = to_address(parameter(parameters, 0, "the address")?)?;
            pool_content(node, Some(sender))
        }
        "testing_buildBlockV1" | "testing_commitBlockV1" if node.is_for_tests => {
            for_tests(node, method, parameters)
        }
        "eth_sendRawTransaction" => {
            let raw = to_bytes(
                parameter(parameters, 0, "the transaction")?,
                "the transaction",
            )?;
            match node.add_transaction(raw) {
                Ok(hash) => Ok(data(&hash)),
                Err(problem) => Err(broken(problem)),
            }
        }
        "eth_getRawTransactionByHash" | "debug_getRawTransaction" => {
            let hash = to_hash(parameter(parameters, 0, "the hash")?)?;
            Ok(match raw_transaction(node, &hash)? {
                Some(raw) => data(&raw),
                None => Json::Null,
            })
        }
        "debug_traceCall" => trace_call(node, parameters),
        "debug_traceTransaction" => trace_transaction(node, parameters),
        "debug_traceBlockByNumber" | "debug_traceBlockByHash" => {
            trace_whole_block(node, method, parameters)
        }
        "trace_block"
        | "trace_transaction"
        | "trace_get"
        | "trace_filter"
        | "trace_call"
        | "trace_callMany"
        | "trace_rawTransaction"
        | "trace_replayTransaction"
        | "trace_replayBlockTransactions" => answer_traces(node, method, parameters),
        "debug_getRawHeader" | "debug_getRawBlock" | "debug_getRawReceipts" => {
            let hash = need_block(node, parameters.first())?;
            match method {
                "debug_getRawReceipts" => {
                    let all = node.receipts(&hash).map_err(broken)?.ok_or(no_receipts())?;
                    let mut out = Vec::with_capacity(all.len());
                    for receipt in &all {
                        out.push(data(&receipt.encode()));
                    }
                    Ok(Json::List(out))
                }
                _ => match read_block(node, &hash)? {
                    Some((body, _)) if method == "debug_getRawHeader" => Ok(data(&body.header)),
                    Some((_, bytes)) => Ok(data(&bytes)),
                    None => Ok(Json::Null),
                },
            }
        }
        _ => Err(fail(-32601, "this method doesn't exist")),
    }
}
