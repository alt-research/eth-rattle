// The methods of JSON-RPC for users.

use chain::{Access, Body, Error, Header, Receipt, Rules, Transaction, decode_block};
use chain::{next_base_fee, transaction_hash};
use evm::{Address, Fork, Hash};
use hashes::keccak256;
use json::Json;
use u256::U256;

use crate::answer::{
    Answer, Failure, broken, client_name, fail, parameter, to_hash, to_number, wrong,
};
use crate::node::Node;
use crate::show;
use crate::show::{LogPlace, Prices, data, object, quantity, text, wide};

/// How much gas a call can use that isn't a transaction.
const MOST_CALL_GAS: u64 = 50_000_000;
/// How many logs one answer can have, and how many blocks can be read for it.
const MOST_LOGS: usize = 10_000;
const MOST_SEARCHED: usize = 20_000;
const MOST_FEE_BLOCKS: u64 = 1024;
const MOST_PERCENTILES: usize = 100;
const MOST_PROOFS: usize = 1024;
/// How many of the newest blocks show which tip is enough, and how many of the
/// lowest tips of each.
const TIP_BLOCKS: u64 = 20;
const TIPS_OF_BLOCK: usize = 3;
/// Which tip to offer when there is nothing to go by.
const USUAL_TIP: u64 = 1_000_000;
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
fn need_block(node: &Node, value: Option<&Json>) -> Result<Hash, Failure> {
    match find_block(node, value)? {
        Some(hash) => Ok(hash),
        None => Err(fail(-32000, "this block isn't known")),
    }
}

fn no_state() -> Failure {
    fail(-32000, "the state after this block isn't kept")
}

fn no_receipts() -> Failure {
    fail(-32000, "the receipts of this block weren't kept")
}

/// What is in a block, and its encoding.
fn read_block(node: &mut Node, hash: &Hash) -> Result<Option<(Body, Vec<u8>)>, Failure> {
    let stored = node.body(hash).map_err(broken)?;
    let known = match node.block(hash) {
        Some(known) => known,
        None => return Ok(None),
    };
    let block = match stored {
        Some(stored) => stored.block,
        // The first block has nothing but its header.
        None => {
            let withdrawals: &[Vec<u8>] = &[];
            let header = known.header.encode(known.fork);
            let has_withdrawals = known.fork >= Fork::Shanghai;
            chain::encode_block(&header, &[], has_withdrawals.then_some(withdrawals))
        }
    };
    match decode_block(&block) {
        Ok(body) => Ok(Some((body, block))),
        Err(_) => Err(broken(String::from("a block on disk is damaged"))),
    }
}

fn show_block(node: &mut Node, hash: Option<Hash>, parameters: &[Json]) -> Answer {
    let hash = match hash {
        Some(hash) => hash,
        None => return Ok(Json::Null),
    };
    let with_transactions = matches!(parameters.get(1), Some(Json::Bool(true)));
    let (body, bytes) = match read_block(node, &hash)? {
        Some(found) => found,
        None => return Ok(Json::Null),
    };
    match node.block(&hash) {
        Some(known) => {
            let rules = rules(node, &known.header)?;
            let size = bytes.len();
            Ok(show::block(known, &body, size, with_transactions, &rules))
        }
        None => Ok(Json::Null),
    }
}

// Accounts.

fn to_address(value: &Json) -> Result<Address, Failure> {
    match value.bytes() {
        Some(bytes) if bytes.len() == 20 => {
            let mut address = [0u8; 20];
            address.copy_from_slice(&bytes);
            Ok(address)
        }
        _ => Err(wrong("the address")),
    }
}

fn to_wide(value: &Json, name: &str) -> Result<U256, Failure> {
    match value.bytes() {
        Some(bytes) if bytes.len() <= 32 => Ok(U256::from_be_slice(&bytes)),
        _ => Err(wrong(name)),
    }
}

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
        let is_whole = slot.text().unwrap_or("").len() == 66;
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
    Ok(object(vec![
        ("address", data(&address)),
        ("accountProof", show::list_of_data(&nodes)),
        ("balance", wide(&state.balance(&address))),
        ("codeHash", data(&state.code_hash(&address))),
        ("nonce", quantity(state.nonce(&address))),
        ("storageHash", data(&root)),
        ("storageProof", Json::List(shown)),
    ]))
}

// Transactions and receipts.

fn show_transaction(node: &mut Node, block: &Hash, index: usize) -> Answer {
    let (body, _) = match read_block(node, block)? {
        Some(found) => found,
        None => return Ok(Json::Null),
    };
    match (body.transactions.get(index), node.block(block)) {
        (Some(raw), Some(known)) => {
            let prices = Prices::of(&known.header, &rules(node, &known.header)?);
            Ok(show::transaction(raw, Some((known, index, &prices))).unwrap_or(Json::Null))
        }
        _ => Ok(Json::Null),
    }
}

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

/// The receipts of a block, or the one at a place in there.
fn receipts(node: &mut Node, block: &Hash, only: Option<usize>) -> Result<Vec<Json>, Failure> {
    let all = node.receipts(block).map_err(broken)?.ok_or(no_receipts())?;
    let (body, _) = match read_block(node, block)? {
        Some(found) => found,
        None => return Ok(Vec::new()),
    };
    let known = match node.block(block) {
        Some(known) => known,
        None => return Ok(Vec::new()),
    };
    let rules = rules(node, &known.header)?;
    let mut out = Vec::new();
    let (mut gas, mut logs) = (0, 0);
    for (index, (raw, receipt)) in body.transactions.iter().zip(&all).enumerate() {
        if only.is_none() || only == Some(index) {
            let place = LogPlace {
                block: known,
                transaction: transaction_hash(raw),
                index,
                before: logs,
            };
            let shown = show::receipt(raw, receipt, &place, gas, &rules);
            out.push(shown.ok_or(broken(String::from("a receipt on disk is damaged")))?);
        }
        gas = receipt.cumulative_gas;
        logs += receipt.logs.len();
    }
    Ok(out)
}

fn rules(node: &Node, header: &Header) -> Result<Rules, Failure> {
    match node.config.rules_at(header.timestamp) {
        Some(rules) => Ok(rules),
        None => Err(fail(-32000, "no fork is known for this block")),
    }
}

// Logs.

/// Which logs somebody wants.
struct Filter {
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

fn read_filter(value: &Json) -> Result<Filter, Failure> {
    let mut filter = Filter {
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

impl Filter {
    fn fits(&self, log: &evm::Log) -> bool {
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
    fn may_be_in(&self, bloom: &[u8]) -> bool {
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
fn range(node: &Node, value: &Json) -> Result<Vec<Hash>, Failure> {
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
    let mut out = Vec::new();
    let mut at = from;
    while at <= to && at <= last {
        if let Some(hash) = node.at_number(at) {
            out.push(hash);
        }
        at += 1;
    }
    Ok(out)
}

fn logs(node: &mut Node, value: &Json) -> Result<Vec<Json>, Failure> {
    let filter = read_filter(value)?;
    let mut out = Vec::new();
    let mut searched = 0;
    for hash in range(node, value)? {
        match node.block(&hash) {
            Some(known) if filter.may_be_in(&known.header.logs_bloom) => {}
            _ => continue,
        }
        if node
            .block(&hash)
            .is_none_or(|known| known.header.gas_used == 0)
        {
            continue;
        }
        searched += 1;
        if searched > MOST_SEARCHED {
            return Err(fail(-32005, "too many blocks to search"));
        }
        let receipts = node.receipts(&hash).map_err(broken)?.ok_or(no_receipts())?;
        if !receipts
            .iter()
            .any(|receipt| receipt.logs.iter().any(|log| filter.fits(log)))
        {
            continue;
        }
        add_logs(node, &hash, &filter, &receipts, &mut out)?;
        if out.len() > MOST_LOGS {
            return Err(fail(-32005, "more than 10000 logs"));
        }
    }
    Ok(out)
}

fn add_logs(
    node: &mut Node,
    hash: &Hash,
    filter: &Filter,
    receipts: &[Receipt],
    out: &mut Vec<Json>,
) -> Result<(), Failure> {
    let (body, _) = match read_block(node, hash)? {
        Some(found) => found,
        None => return Ok(()),
    };
    let known = match node.block(hash) {
        Some(known) => known,
        None => return Ok(()),
    };
    let mut before = 0;
    for (index, (raw, receipt)) in body.transactions.iter().zip(receipts).enumerate() {
        if receipt.logs.iter().any(|log| filter.fits(log)) {
            let place = LogPlace {
                block: known,
                transaction: transaction_hash(raw),
                index,
                before,
            };
            for (i, log) in receipt.logs.iter().enumerate() {
                if filter.fits(log) {
                    out.push(show::log(log, &place, i));
                }
            }
        }
        before += receipt.logs.len();
    }
    Ok(())
}

// Calls.

fn access_list(value: &Json) -> Result<Vec<Access>, Failure> {
    let mut out = Vec::new();
    for item in value.items() {
        let address = item.get("address").ok_or(wrong("the access list"))?;
        let mut slots = Vec::new();
        if let Some(keys) = item.get("storageKeys") {
            for key in keys.items() {
                slots.push(to_wide(key, "a slot")?);
            }
        }
        out.push(Access {
            address: to_address(address)?,
            slots,
        });
    }
    Ok(out)
}

/// Reads what a call is to do. It is like a transaction without a signature.
fn read_call(node: &Node, value: &Json) -> Result<Transaction, Failure> {
    if value.members().is_empty() {
        return Err(wrong("the call"));
    }
    for name in ["blobVersionedHashes", "authorizationList", "frames"] {
        if value.get(name).is_some_and(|list| !list.items().is_empty()) {
            return Err(wrong(&format!("calls can't have {name} here")));
        }
    }
    let given = |name: &str| match value.get(name) {
        None | Some(Json::Null) => None,
        Some(value) => Some(value),
    };
    let amount = |name: &str| match given(name) {
        Some(value) => to_wide(value, name),
        None => Ok(u256::ZERO),
    };
    let address = |name: &str| -> Result<Option<Address>, Failure> {
        match given(name) {
            Some(value) => Ok(Some(to_address(value)?)),
            None => Ok(None),
        }
    };
    let data = match (given("input"), given("data")) {
        (Some(input), Some(data)) if input.bytes() != data.bytes() => {
            return Err(wrong("input and data differ"));
        }
        (Some(data), _) | (None, Some(data)) => data.bytes().ok_or(wrong("the data"))?,
        (None, None) => Vec::new(),
    };
    let mut gas = MOST_CALL_GAS;
    if let Some(value) = given("gas") {
        let wanted = to_number(value)?;
        if wanted < gas {
            gas = wanted;
        }
    }
    let (max_fee, max_priority_fee) = if given("gasPrice").is_some() {
        if given("maxFeePerGas").is_some() || given("maxPriorityFeePerGas").is_some() {
            return Err(wrong("both gasPrice and maxFeePerGas"));
        }
        (amount("gasPrice")?, amount("gasPrice")?)
    } else {
        (amount("maxFeePerGas")?, amount("maxPriorityFeePerGas")?)
    };
    Ok(Transaction {
        kind: 2,
        chain_id: Some(node.config.chain_id),
        nonce: 0,
        max_priority_fee,
        max_fee,
        gas,
        to: address("to")?,
        value: amount("value")?,
        data,
        access_list: match given("accessList") {
            Some(list) => access_list(list)?,
            None => Vec::new(),
        },
        max_blob_fee: u256::ZERO,
        blob_hashes: Vec::new(),
        authorizations: Vec::new(),
        sender: address("from")?.unwrap_or([0u8; 20]),
        frames: None,
    })
}

/// The text of a failure that a contract has written with `require`.
fn reason(output: &[u8]) -> Option<&str> {
    if output.len() < 68 || output[..4] != [0x08, 0xc3, 0x79, 0xa0] {
        return None;
    }
    let size = U256::from_be_slice(&output[36..68]).to_u64()? as usize;
    let rest = &output[68..];
    if size > rest.len() {
        return None;
    }
    std::str::from_utf8(&rest[..size]).ok()
}

fn attempt(node: &mut Node, at: &Hash, call: &Transaction) -> Result<chain::Trial, Failure> {
    match node.attempt(at, call) {
        Some(Ok(trial)) => Ok(trial),
        Some(Err(Error::Unknown(problem))) => {
            Err(broken(format!("the state is damaged: {problem:?}")))
        }
        Some(Err(Error::Transaction(_, error))) => {
            Err(fail(-32000, &format!("the call can't run: {error:?}")))
        }
        Some(Err(error)) => Err(fail(-32000, &format!("{error:?}"))),
        None => Err(no_state()),
    }
}

/// What to say of a call that has failed.
fn failure(call: &Transaction, trial: &chain::Trial) -> Failure {
    if trial.output.is_empty() && trial.gas_used >= call.gas {
        return fail(-32000, "the call failed or ran out of gas");
    }
    let message = match reason(&trial.output) {
        Some(reason) => format!("execution reverted: {reason}"),
        None => String::from("execution reverted"),
    };
    Failure {
        code: 3,
        message,
        data: Some(trial.output.clone()),
    }
}

/// Changes to the state or the block before a call aren't supported. To leave
/// them out would give a wrong answer.
fn refuse_changes(parameters: &[Json], from: usize) -> Result<(), Failure> {
    for value in parameters.iter().skip(from) {
        if !value.members().is_empty() {
            return Err(wrong("the state can't be changed before a call here"));
        }
    }
    Ok(())
}

fn call(node: &mut Node, parameters: &[Json]) -> Answer {
    let call = read_call(node, parameter(parameters, 0, "the call")?)?;
    refuse_changes(parameters, 2)?;
    let at = need_block(node, parameters.get(1))?;
    let trial = attempt(node, &at, &call)?;
    if trial.success {
        Ok(data(&trial.output))
    } else {
        Err(failure(&call, &trial))
    }
}

/// Finds a gas limit that is enough for a call, and at most about 1.5% more than
/// that.
fn estimate(node: &mut Node, parameters: &[Json]) -> Answer {
    let mut call = read_call(node, parameter(parameters, 0, "the call")?)?;
    refuse_changes(parameters, 2)?;
    let at = need_block(node, parameters.get(1))?;
    let header = match node.block(&at) {
        Some(known) => known.header.clone(),
        None => return Err(no_state()),
    };
    let fork = rules(node, &header)?.fork;
    let mut most = header.gas_limit;
    if fork == Fork::Osaka && most > chain::GAS_CAP {
        most = chain::GAS_CAP;
    }
    if call.gas < most {
        most = call.gas;
    }
    // Nobody can use more gas than they can pay for.
    if !call.max_fee.is_zero() {
        let sender = call.sender;
        let balance = node.state(&at).ok_or(no_state())?.balance(&sender);
        let left = match balance.checked_sub(&call.value) {
            Some(left) => left,
            None => return Err(fail(-32000, "insufficient funds for transfer")),
        };
        let affordable = left.div(&call.max_fee).saturating_u64();
        if affordable < most {
            most = affordable;
        }
    }
    call.gas = most;
    let trial = attempt(node, &at, &call)?;
    if !trial.success {
        return Err(failure(&call, &trial));
    }
    // What was used is the least that it can be. Refunds come only at the end, and
    // each call keeps a 64th for its caller, so it often takes some more.
    let mut too_little = trial.gas_used - 1;
    let mut enough = most;
    let mut next = (trial.gas_used + 2300) / 63 * 64 + 64;
    while too_little + 1 < enough && (enough - too_little) > enough / 64 {
        if next <= too_little || next >= enough {
            next = too_little + (enough - too_little) / 2;
        }
        call.gas = next;
        let works = match node.attempt(&at, &call) {
            Some(Ok(trial)) => trial.success,
            _ => false,
        };
        if works {
            enough = next;
        } else {
            too_little = next;
        }
        // Most calls need little more than they use.
        next = if too_little > u64::MAX / 2 {
            0
        } else {
            2 * too_little
        };
    }
    Ok(quantity(enough))
}

// Fees.

/// What the sender of each transaction has paid to the coinbase for a unit of
/// gas, with how much gas it has used, from the lowest on.
fn tips(node: &mut Node, hash: &Hash) -> Result<Vec<(U256, u64)>, Failure> {
    let receipts = node.receipts(hash).map_err(broken)?.ok_or(no_receipts())?;
    if receipts.is_empty() {
        return Ok(Vec::new());
    }
    let (body, _) = match read_block(node, hash)? {
        Some(found) => found,
        None => return Ok(Vec::new()),
    };
    let prices = match node.block(hash) {
        Some(known) => Prices::of(&known.header, &rules(node, &known.header)?),
        None => return Ok(Vec::new()),
    };
    let mut out = Vec::with_capacity(receipts.len());
    let mut before = 0;
    for (raw, receipt) in body.transactions.iter().zip(&receipts) {
        let gas_used = receipt.cumulative_gas - before;
        if let Some(price) = show::price_of(raw, &prices, gas_used) {
            let tip = price.checked_sub(&prices.base_fee).unwrap_or(u256::ZERO);
            out.push((tip, gas_used));
        }
        before = receipt.cumulative_gas;
    }
    out.sort();
    Ok(out)
}

/// A tip that has been enough in the newest blocks.
fn good_tip(node: &mut Node) -> Result<U256, Failure> {
    let last = node.head_header().number;
    let mut found = Vec::new();
    let mut back = 0;
    while back < TIP_BLOCKS && back <= last {
        if let Some(hash) = node.at_number(last - back) {
            for (tip, _) in tips(node, &hash)?.iter().take(TIPS_OF_BLOCK) {
                if !tip.is_zero() {
                    found.push(*tip);
                }
            }
        }
        back += 1;
    }
    if found.is_empty() {
        return Ok(U256::from_u64(USUAL_TIP));
    }
    found.sort();
    Ok(found[(found.len() - 1) * 6 / 10])
}

fn gas_price(node: &mut Node) -> Answer {
    let tip = good_tip(node)?;
    let base_fee = next_base_fee(node.head_header()).unwrap_or(u256::ZERO);
    Ok(wide(&base_fee.wrapping_add(&tip)))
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
    let digits = part as u128 * 1_000_000_000_000_000_000 / whole as u128;
    let text = format!("0.{digits:018}");
    Json::Number(String::from(
        text.trim_end_matches('0').trim_end_matches('.'),
    ))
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
fn rewards(sorted: &[(U256, u64)], percentiles: &[u64]) -> Json {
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

fn fee_history(node: &mut Node, parameters: &[Json]) -> Answer {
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
        return Ok(object(vec![
            ("oldestBlock", quantity(0)),
            ("gasUsedRatio", Json::Null),
        ]));
    }

    let first = last + 1 - count;
    let (mut base_fees, mut blob_fees) = (Vec::new(), Vec::new());
    let (mut ratios, mut blob_ratios, mut all_rewards) = (Vec::new(), Vec::new(), Vec::new());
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
            let sorted = tips(node, &hash)?;
            all_rewards.push(rewards(&sorted, &percentiles));
        }
        if number == last {
            let next = next_base_fee(&header).unwrap_or(u256::ZERO);
            base_fees.push(wide(&next));
            blob_fees.push(wide(&next_blob_base_fee(node, &header)?));
        }
        number += 1;
    }
    let mut out = vec![
        ("oldestBlock", quantity(first)),
        ("baseFeePerGas", Json::List(base_fees)),
        ("gasUsedRatio", Json::List(ratios)),
        ("baseFeePerBlobGas", Json::List(blob_fees)),
        ("blobGasUsedRatio", Json::List(blob_ratios)),
    ];
    if !percentiles.is_empty() {
        out.push(("reward", Json::List(all_rewards)));
    }
    Ok(object(out))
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

pub fn for_users(node: &mut Node, method: &str, parameters: &[Json]) -> Answer {
    match method {
        "web3_clientVersion" => Ok(Json::Text(client_name())),
        "web3_sha3" => {
            let bytes = parameter(parameters, 0, "the data")?.bytes();
            Ok(data(&keccak256(&bytes.ok_or(wrong("the data"))?)))
        }
        "net_version" => Ok(Json::Text(format!("{}", node.config.chain_id))),
        // It finds no others, and none can find it.
        "net_listening" => Ok(Json::Bool(false)),
        "admin_nodeInfo" => Ok(object(vec![
            (
                "enode",
                match &node.enode {
                    Some(name) => text(name),
                    None => Json::Null,
                },
            ),
            ("name", Json::Text(client_name())),
        ])),
        "net_peerCount" => Ok(quantity(node.peers as u64)),
        // It has no keys.
        "eth_accounts" => Ok(Json::List(Vec::new())),
        "eth_chainId" => Ok(quantity(node.config.chain_id)),
        "eth_blockNumber" => Ok(quantity(node.head_header().number)),
        "eth_syncing" => {
            if !node.is_behind {
                return Ok(Json::Bool(false));
            }
            Ok(object(vec![
                ("startingBlock", quantity(0)),
                ("currentBlock", quantity(node.head_header().number)),
                ("highestBlock", quantity(node.highest)),
            ]))
        }
        "eth_getBlockByNumber" | "eth_getBlockByHash" => {
            let hash = named(node, method, parameters)?;
            show_block(node, hash, parameters)
        }
        "eth_getBlockTransactionCountByNumber" | "eth_getBlockTransactionCountByHash" => {
            match named(node, method, parameters)? {
                Some(hash) => match read_block(node, &hash)? {
                    Some((body, _)) => Ok(quantity(body.transactions.len() as u64)),
                    None => Ok(Json::Null),
                },
                None => Ok(Json::Null),
            }
        }
        // There are none since the merge.
        "eth_getUncleCountByBlockNumber" | "eth_getUncleCountByBlockHash" => {
            match named(node, method, parameters)? {
                Some(_) => Ok(quantity(0)),
                None => Ok(Json::Null),
            }
        }
        "eth_getUncleByBlockNumberAndIndex" | "eth_getUncleByBlockHashAndIndex" => Ok(Json::Null),
        "eth_getTransactionByBlockNumberAndIndex" | "eth_getTransactionByBlockHashAndIndex" => {
            let index = to_number(parameter(parameters, 1, "the index")?)?;
            match named(node, method, parameters)? {
                Some(hash) => show_transaction(node, &hash, index as usize),
                None => Ok(Json::Null),
            }
        }
        "eth_getTransactionByHash" => {
            let hash = to_hash(parameter(parameters, 0, "the hash")?)?;
            if let Some((block, index)) = node.find_transaction(&hash) {
                return show_transaction(node, &block, index);
            }
            Ok(match node.waiting_transaction(&hash) {
                Some(raw) => show::transaction(raw, None).unwrap_or(Json::Null),
                None => Json::Null,
            })
        }
        "eth_getTransactionReceipt" => {
            let hash = to_hash(parameter(parameters, 0, "the hash")?)?;
            match node.find_transaction(&hash) {
                Some((block, index)) => {
                    let found = receipts(node, &block, Some(index))?.pop();
                    Ok(found.unwrap_or(Json::Null))
                }
                None => Ok(Json::Null),
            }
        }
        "eth_getBlockReceipts" => match find_block(node, parameters.first())? {
            Some(hash) => Ok(Json::List(receipts(node, &hash, None)?)),
            None => Ok(Json::Null),
        },
        "eth_getLogs" => Ok(Json::List(logs(
            node,
            parameter(parameters, 0, "the filter")?,
        )?)),
        "eth_getBalance" | "eth_getTransactionCount" | "eth_getCode" | "eth_getStorageAt" => {
            account(node, method, parameters)
        }
        "eth_getProof" => proof(node, parameters),
        "eth_call" => call(node, parameters),
        "eth_estimateGas" => estimate(node, parameters),
        "eth_gasPrice" => gas_price(node),
        "eth_maxPriorityFeePerGas" => Ok(wide(&good_tip(node)?)),
        "eth_blobBaseFee" => Ok(wide(&next_blob_base_fee(node, node.head_header())?)),
        "eth_feeHistory" => fee_history(node, parameters),
        "eth_sendRawTransaction" => {
            let raw = parameter(parameters, 0, "the transaction")?.bytes();
            let raw = raw.ok_or(wrong("the transaction"))?;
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
