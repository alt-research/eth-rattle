// Showing what transactions do in the form of Parity's client, which other clients have
// taken over: the methods that begin with `trace_`.
//
// There are three views of a transaction. `trace` is a flat list of its calls, `stateDiff` what
// it changes in the state, and `vmTrace` each instruction with what it leaves behind.

use std::collections::BTreeMap;
use std::sync::Arc;

use chain::{BlockChange, Changes, Transaction, rewards};
use evm::{Effects, TRACE_SIZE, TracedCall};
use evm::{Hash, REVERTED, Step, Trace, TraceOptions, TracedAccount, TracedAccounts};
use json::{Json, to_hex, write};
use u256::U256;

use crate::answer::{Answer, Failure, fail, parameter, to_address, to_bytes};
use crate::answer::{to_hash, to_number, wrong};
use crate::calls::{read_with, refusal};
use crate::node::Node;
use crate::overrides::{read_accounts, read_block_of_call};
use crate::show::{data, object, quantity, text, wide};
use crate::trace::{number, too_large, trace_block};
use crate::users::{no_state, read_block, stopped};
use crate::visit::{Chain, Stops, Visit};

/// How many blocks one filter can go through.
const MOST_BLOCKS: u64 = 1000;
/// How many calls can come at once.
const MOST_CALLS: usize = 1000;

const CREATE2: u8 = 0xf5;
const SELFDESTRUCT: u8 = 0xff;

/// The views that somebody wants.
#[derive(Clone, Copy, Default)]
struct Wanted {
    calls: bool,
    changes: bool,
    steps: bool,
}

const ONLY_CALLS: Wanted = Wanted {
    calls: true,
    changes: false,
    steps: false,
};

impl Wanted {
    fn read(value: &Json) -> Result<Wanted, Failure> {
        let names = match value {
            Json::List(names) => names,
            _ => return Err(wrong("the types of the traces")),
        };
        let mut wanted = Wanted::default();
        for name in names {
            match name.text() {
                Some("trace") => wanted.calls = true,
                Some("stateDiff") => wanted.changes = true,
                Some("vmTrace") => wanted.steps = true,
                _ => return Err(wrong("the types of the traces")),
            }
        }
        Ok(wanted)
    }

    fn options(self) -> TraceOptions {
        TraceOptions {
            nested: self.calls || self.steps,
            accounts: self.changes,
            steps: self.steps,
            effects: self.steps,
            codes: self.steps,
            ..TraceOptions::default()
        }
    }
}

/// Answers all of these methods.
pub fn answer_traces(node: &mut Node, method: &str, parameters: &[Json]) -> Answer {
    let first = parameter(parameters, 0, "the first one")?;
    match method {
        "trace_block" => {
            let block = past_block(node, Some(first))?;
            Ok(Json::List(calls_of_block(node, &block, None)?))
        }
        "trace_transaction" => match calls_of_transaction(node, first)? {
            Some(calls) => Ok(Json::List(calls)),
            None => Ok(Json::Null),
        },
        "trace_get" => {
            let place = read_place(parameter(parameters, 1, "the place")?)?;
            Ok(match calls_of_transaction(node, first)? {
                Some(calls) => find_place(calls, &place),
                None => Json::Null,
            })
        }
        "trace_filter" => filter(node, first),
        "trace_replayTransaction" => {
            let hash = to_hash(first)?;
            let wanted = Wanted::read(parameter(parameters, 1, "the types of the traces")?)?;
            match node.find_transaction(&hash) {
                Some((block, index)) => {
                    let mut shown = replay(node, &block, Some(index), wanted)?;
                    Ok(shown.pop().unwrap_or(Json::Null))
                }
                None => Ok(Json::Null),
            }
        }
        _ => {
            let wanted = Wanted::read(parameter(parameters, 1, "the types of the traces")?)?;
            let block = past_block(node, Some(first))?;
            Ok(Json::List(replay(node, &block, None, wanted)?))
        }
    }
}

// Running transactions again.

/// A block that is there already, which the pending one isn't.
fn past_block(chain: &impl Chain, value: Option<&Json>) -> Result<Hash, Failure> {
    if value.and_then(Json::text) == Some("pending") {
        return Err(wrong("the pending block has no traces"));
    }
    chain.need(value)
}

/// The traces of a block's transactions, or of one of them, with their hashes.
fn run_again(
    node: &mut Node,
    block: &Hash,
    only: Option<usize>,
    wanted: Wanted,
) -> Result<Vec<(Hash, Trace)>, Failure> {
    // Nothing has run in the first block.
    if *block == node.first {
        return Ok(Vec::new());
    }
    let (fork, traces) = trace_block(node, block, only, &wanted.options())?;
    let transactions = match read_block(node, block)? {
        Some((body, _)) => body.transactions,
        None => Vec::new(),
    };
    let mut out = Vec::with_capacity(traces.len());
    let first = only.unwrap_or(0);
    for (raw, trace) in transactions.iter().skip(first).zip(traces) {
        if trace.is_full {
            return Err(too_large());
        }
        out.push((chain::transaction_hash(raw, fork), trace));
    }
    Ok(out)
}

fn replay(
    node: &mut Node,
    block: &Hash,
    only: Option<usize>,
    wanted: Wanted,
) -> Result<Vec<Json>, Failure> {
    let mut out = Vec::new();
    for (hash, trace) in run_again(node, block, only, wanted)? {
        out.push(show(node, wanted, &trace, Some(&hash))?);
    }
    Ok(out)
}

/// Where the calls of a transaction or the rewards of a block belong.
pub struct Place {
    pub block: Hash,
    pub number: u64,
    pub transaction: Option<(Hash, usize)>,
}

impl Place {
    pub fn add_to(&self, members: &mut Vec<(&'static str, Json)>) {
        members.push(("blockHash", data(&self.block)));
        members.push(("blockNumber", number(self.number)));
        let (hash, index) = match &self.transaction {
            Some((hash, index)) => (data(hash), number(*index as u64)),
            None => (Json::Null, Json::Null),
        };
        members.push(("transactionHash", hash));
        members.push(("transactionPosition", index));
    }
}

/// Every call in a block, or in one of its transactions. Before the merge, the rewards come
/// after those of the whole block.
fn calls_of_block(
    node: &mut Node,
    block: &Hash,
    only: Option<usize>,
) -> Result<Vec<Json>, Failure> {
    let mut out = Vec::new();
    let (fork, header) = match node.block(block) {
        Some(known) => (known.fork, known.header.clone()),
        None => return Err(no_state()),
    };
    let mut place = Place {
        block: *block,
        number: header.number,
        transaction: None,
    };
    let first = only.unwrap_or(0);
    for (i, (hash, trace)) in run_again(node, block, only, ONLY_CALLS)?
        .into_iter()
        .enumerate()
    {
        place.transaction = Some((hash, first + i));
        out.append(&mut show_calls(node, &trace, Some(&place))?);
    }
    if only.is_some() || *block == node.first {
        return Ok(out);
    }
    place.transaction = None;
    let ommers = match read_block(node, block)? {
        Some((body, _)) => body.ommers,
        None => Vec::new(),
    };
    for reward in rewards(&node.config, fork, &header, &ommers).map_err(refusal)? {
        let kind = if reward.is_for_ommer {
            "uncle"
        } else {
            "block"
        };
        let action = object(vec![
            ("author", data(&reward.to)),
            ("rewardType", text(kind)),
            ("value", quantity(reward.value)),
        ]);
        let mut members = vec![
            ("action", action),
            ("result", Json::Null),
            ("subtraces", number(0)),
            ("traceAddress", Json::List(Vec::new())),
            ("type", text("reward")),
        ];
        place.add_to(&mut members);
        out.push(object(members));
    }
    Ok(out)
}

fn calls_of_transaction(node: &mut Node, hash: &Json) -> Result<Option<Vec<Json>>, Failure> {
    let hash = to_hash(hash)?;
    match node.find_transaction(&hash) {
        Some((block, index)) => Ok(Some(calls_of_block(node, &block, Some(index))?)),
        None => Ok(None),
    }
}

fn read_place(value: &Json) -> Result<Json, Failure> {
    let items = match value {
        Json::List(items) => items,
        _ => return Err(wrong("the place")),
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(read_count(item, "the place")?);
    }
    Ok(show_way(&out))
}

fn find_place(calls: Vec<Json>, place: &Json) -> Json {
    for call in calls {
        if call.get("traceAddress") == Some(place) {
            return call;
        }
    }
    Json::Null
}

/// Transactions that aren't in a block, each after the one before it.
pub struct Tries {
    all: Vec<(Transaction, TraceOptions)>,
    wanted: Vec<Wanted>,
    changes: Changes,
    /// Whether the answer is a list.
    are_many: bool,
    are_signed: bool,
}

/// What is to be different before the calls: accounts, and then the block that they run in.
fn read_changes(parameters: &[Json], first: usize) -> Result<Changes, Failure> {
    let empty = Json::Null;
    let place = |index: usize| parameters.get(index).unwrap_or(&empty);
    Ok(Changes {
        accounts: read_accounts(place(first))?,
        block: read_block_of_call(place(first + 1))?,
    })
}

/// Reads such a question, and after which block that is.
pub fn read_tries(
    chain: &impl Chain,
    method: &str,
    parameters: &[Json],
) -> Result<(Tries, Hash), Failure> {
    let first = parameter(parameters, 0, "the first one")?;
    if method == "trace_callMany" {
        let list = match first {
            Json::List(list) if list.len() <= MOST_CALLS => list,
            _ => return Err(wrong("the calls")),
        };
        let mut calls = Vec::with_capacity(list.len());
        for pair in list {
            match pair.items() {
                [call, types] => calls.push((call, Wanted::read(types)?)),
                _ => return Err(wrong("the calls")),
            }
        }
        let block = past_block(chain, parameters.get(1))?;
        let changes = read_changes(parameters, 2)?;
        return Ok((read_calls(chain, &calls, &block, changes, true)?, block));
    }
    if method == "trace_call" {
        let wanted = Wanted::read(parameter(parameters, 1, "the types of the traces")?)?;
        let block = past_block(chain, parameters.get(2))?;
        let changes = read_changes(parameters, 3)?;
        let tries = read_calls(chain, &[(first, wanted)], &block, changes, false)?;
        return Ok((tries, block));
    }
    // A signed transaction on the newest state, which nobody sends to others.
    let raw = to_bytes(first, "the transaction")?;
    let wanted = Wanted::read(parameter(parameters, 1, "the types of the traces")?)?;
    let block = chain.need(None)?;
    let header = chain.header(&block).ok_or(no_state())?;
    let fork = match BlockChange::default().rules(chain.config(), &header) {
        Some(rules) => rules.fork,
        None => return Err(fail(-32000, "no fork is known for this block")),
    };
    let transaction = Transaction::decode(&raw, fork)
        .map_err(|error| fail(-32000, &format!("the transaction isn't valid: {error:?}")))?;
    let tries = Tries {
        all: vec![(transaction, wanted.options())],
        wanted: vec![wanted],
        changes: Changes::default(),
        are_many: false,
        are_signed: true,
    };
    Ok((tries, block))
}

/// Reads calls that nobody has signed.
fn read_calls(
    chain: &impl Chain,
    calls: &[(&Json, Wanted)],
    block: &Hash,
    changes: Changes,
    are_many: bool,
) -> Result<Tries, Failure> {
    let mut tries = Tries {
        all: Vec::with_capacity(calls.len()),
        wanted: Vec::with_capacity(calls.len()),
        changes,
        are_many,
        are_signed: false,
    };
    for (call, wanted) in calls {
        let change = tries.changes.block.clone();
        let (call, _, _) = read_with(chain, call, block, Vec::new(), change)?;
        tries.all.push((call.transaction, wanted.options()));
        tries.wanted.push(*wanted);
    }
    Ok(tries)
}

impl Tries {
    pub fn answer(self, visit: &mut Visit) -> Answer {
        let traces = visit
            .trace_attempts(&self.changes, &self.all, self.are_signed)
            .map_err(refusal)?;
        let mut out = Vec::with_capacity(traces.len());
        for (wanted, trace) in self.wanted.iter().zip(traces) {
            if trace.is_full {
                return Err(too_large());
            }
            out.push(show(visit, *wanted, &trace, None)?);
        }
        match self.are_many {
            true => Ok(Json::List(out)),
            false => out.pop().ok_or(too_large()),
        }
    }
}

// Finding calls by their addresses.

fn read_count(value: &Json, name: &str) -> Result<u64, Failure> {
    match value {
        Json::Number(digits) => digits.parse().map_err(|_| wrong(name)),
        value => to_number(value),
    }
}

fn read_addresses(value: Option<&Json>) -> Result<Vec<String>, Failure> {
    let items = match value {
        None | Some(Json::Null) => return Ok(Vec::new()),
        Some(Json::List(items)) if items.len() <= MOST_CALLS => items,
        Some(_) => return Err(wrong("the addresses")),
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(to_hex(&to_address(item)?));
    }
    Ok(out)
}

struct Filter {
    from: Vec<String>,
    to: Vec<String>,
    /// Whether one of the two lists is enough.
    is_union: bool,
}

impl Filter {
    fn has(&self, call: &Json) -> bool {
        if self.from.is_empty() && self.to.is_empty() {
            return true;
        }
        let member = |name: &str, inside: &str| {
            let address = call.get(name).and_then(|action| action.get(inside));
            address.and_then(Json::text).unwrap_or("")
        };
        let (from, to) = match call.get("type").and_then(Json::text) {
            Some("create") => (member("action", "from"), member("result", "address")),
            Some("suicide") => (
                member("action", "address"),
                member("action", "refundAddress"),
            ),
            // Nobody has sent this.
            Some("reward") => ("", member("action", "author")),
            _ => (member("action", "from"), member("action", "to")),
        };
        let is_in = |list: &[String], address: &str| list.iter().any(|other| other == address);
        let (is_from, is_to) = (is_in(&self.from, from), is_in(&self.to, to));
        if self.is_union {
            is_from || is_to
        } else {
            (self.from.is_empty() || is_from) && (self.to.is_empty() || is_to)
        }
    }
}

fn filter(node: &mut Node, value: &Json) -> Answer {
    if !matches!(value, Json::Object(_)) {
        return Err(wrong("the filter"));
    }
    let given = |name: &str| match value.get(name) {
        None | Some(Json::Null) => None,
        Some(value) => Some(value),
    };
    let wanted = Filter {
        from: read_addresses(given("fromAddress"))?,
        to: read_addresses(given("toAddress"))?,
        is_union: match given("mode").map(Json::text) {
            None | Some(Some("intersection")) => false,
            Some(Some("union")) => true,
            Some(_) => return Err(wrong("the mode")),
        },
    };
    let mut to_skip = match given("after") {
        Some(count) => read_count(count, "after")?,
        None => 0,
    };
    let most = match given("count") {
        Some(count) => read_count(count, "count")?,
        None => u64::MAX,
    };
    let (first, last) = match given("blockHash") {
        Some(_) if given("fromBlock").is_some() || given("toBlock").is_some() => {
            return Err(wrong("both a block's hash and a range"));
        }
        Some(hash) => {
            let hash = to_hash(hash)?;
            let number = node.block(&hash).map(|known| known.header.number);
            match number {
                Some(number) if node.at_number(number) == Some(hash) => (number, number),
                _ => return Err(fail(-32000, "this block isn't in the chain")),
            }
        }
        None => {
            let first = past_block(node, given("fromBlock"))?;
            let last = past_block(node, given("toBlock"))?;
            let number = |hash: &Hash| node.block(hash).map_or(0, |known| known.header.number);
            (number(&first), number(&last))
        }
    };
    if first > last {
        return Err(wrong("the first block comes after the last"));
    }
    if last - first >= MOST_BLOCKS {
        let problem = format!("this takes more than {MOST_BLOCKS} blocks");
        return Err(fail(-32000, &problem));
    }
    let mut out = Vec::new();
    let mut size = 0;
    for at in first..=last {
        if out.len() as u64 >= most {
            break;
        }
        let block = match node.at_number(at) {
            Some(block) => block,
            None => return Err(fail(-32000, "this block isn't known")),
        };
        for call in calls_of_block(node, &block, None)? {
            if !wanted.has(&call) {
                continue;
            }
            if to_skip > 0 {
                to_skip -= 1;
            } else if (out.len() as u64) < most {
                let call = write(&call);
                size += call.len();
                if size > TRACE_SIZE {
                    return Err(too_large());
                }
                out.push(Json::Written(Arc::new(call)));
            }
        }
    }
    Ok(Json::List(out))
}

// Showing it.

/// This can take longer than the transaction, so it stops like that.
fn show(own: &mut impl Stops, wanted: Wanted, trace: &Trace, hash: Option<&Hash>) -> Answer {
    let output = trace.calls.first().map_or(&[][..], |call| &call.output);
    let calls = if wanted.calls {
        show_calls(own, trace, None)?
    } else {
        Vec::new()
    };
    let mut members = vec![
        ("output", data(output)),
        (
            "stateDiff",
            if wanted.changes {
                show_changes(&trace.accounts)
            } else {
                Json::Null
            },
        ),
        ("trace", Json::List(calls)),
        (
            "vmTrace",
            if wanted.steps {
                show_steps(own, trace)?
            } else {
                Json::Null
            },
        ),
    ];
    if let Some(hash) = hash {
        members.push(("transactionHash", data(hash)));
    }
    Ok(object(members))
}

/// Calls of precompiled contracts are left out, unless they bring ether or are the
/// transaction's own.
fn is_shown(call: &TracedCall) -> bool {
    // With DELEGATECALL, the value is what the caller has got.
    let has_value = !call.value.is_zero() && call.op != 0xf4;
    !call.is_builtin || call.parent.is_none() || has_value
}

/// Where each call is among those that its caller has made, and how many it has made itself.
/// Only calls that are shown count.
pub struct Tree {
    places: Vec<u64>,
    pub counts: Vec<u64>,
}

impl Tree {
    pub fn new(calls: &[TracedCall], is_shown: impl Fn(&TracedCall) -> bool) -> Tree {
        let mut places = vec![0; calls.len()];
        let mut counts = vec![0; calls.len()];
        for (i, call) in calls.iter().enumerate() {
            if let Some(parent) = call.parent {
                if is_shown(call) {
                    places[i] = counts[parent];
                    counts[parent] += 1;
                }
            }
        }
        Tree { places, counts }
    }

    /// The way from the transaction's own call to another.
    pub fn way(&self, calls: &[TracedCall], call: usize) -> Json {
        let mut way = Vec::new();
        let mut at = call;
        while let Some(parent) = calls[at].parent {
            way.push(self.places[at]);
            at = parent;
        }
        way.reverse();
        show_way(&way)
    }
}

/// As text, since many calls deep down would take a lot of memory otherwise.
fn show_way(way: &[u64]) -> Json {
    let mut out = String::from("[");
    for place in way {
        if out.len() > 1 {
            out.push(',');
        }
        out.push_str(&format!("{place}"));
    }
    out.push(']');
    Json::Written(Arc::new(out))
}

/// The calls in the order in which they started, each with its way from the first one.
fn show_calls(
    own: &mut impl Stops,
    trace: &Trace,
    place: Option<&Place>,
) -> Result<Vec<Json>, Failure> {
    let tree = Tree::new(&trace.calls, is_shown);
    let mut out = Vec::with_capacity(trace.calls.len());
    for (i, call) in trace.calls.iter().enumerate() {
        if own.must_stop() {
            return Err(stopped());
        }
        if !is_shown(call) {
            continue;
        }
        let (gas, gas_used) = match trace.own_gas {
            Some(own) if i == 0 => own,
            _ => (call.gas, call.gas_used),
        };
        let mut members = show_call(call, gas, gas_used);
        members.push(("subtraces", number(tree.counts[i])));
        members.push(("traceAddress", tree.way(&trace.calls, i)));
        if let Some(place) = place {
            place.add_to(&mut members);
        }
        out.push(object(members));
    }
    Ok(out)
}

/// One call without those that it makes. `result` is there if it has come to an end, which a
/// revert is too.
pub fn show_call(call: &TracedCall, gas: u64, gas_used: u64) -> Vec<(&'static str, Json)> {
    let to = match &call.to {
        Some(to) => data(to),
        None => Json::Null,
    };
    if call.op == SELFDESTRUCT {
        let action = object(vec![
            ("address", data(&call.from)),
            ("balance", wide(&call.value)),
            ("refundAddress", to),
        ]);
        return vec![
            ("action", action),
            ("result", Json::Null),
            ("type", text("suicide")),
        ];
    }
    let mut action = vec![
        ("from", data(&call.from)),
        ("gas", quantity(gas)),
        ("value", wide(&call.value)),
    ];
    if call.is_creation() {
        let method = if call.op == CREATE2 {
            "create2"
        } else {
            "create"
        };
        action.push(("creationMethod", text(method)));
        action.push(("init", data(&call.input)));
    } else {
        let kind = match call.op {
            0xf2 => "callcode",
            0xf4 => "delegatecall",
            0xfa => "staticcall",
            _ => "call",
        };
        action.push(("callType", text(kind)));
        action.push(("input", data(&call.input)));
        action.push(("to", to.clone()));
    }
    let mut members = vec![
        ("action", object(action)),
        (
            "type",
            text(if call.is_creation() { "create" } else { "call" }),
        ),
    ];
    let mut result = vec![("gasUsed", quantity(gas_used))];
    match &call.error {
        Some(error) => {
            members.push(("error", text(show_error(call, error))));
            if error != REVERTED {
                return members;
            }
            result.push(("output", data(&call.output)));
        }
        None if call.is_creation() => {
            result.push(("address", to));
            result.push(("code", data(&call.output)));
        }
        None => result.push(("output", data(&call.output))),
    }
    members.push(("result", object(result)));
    members
}

/// The names that Parity's client has for errors.
pub fn show_error<'a>(call: &TracedCall, error: &'a str) -> &'a str {
    let begins = |start: &str| error.starts_with(start);
    if error == REVERTED {
        "Reverted"
    } else if begins("stack underflow") {
        "Stack underflow"
    } else if begins("stack limit") {
        "Out of stack"
    } else if begins("invalid opcode") {
        "Bad instruction"
    } else if begins("invalid jump") {
        "Bad jump destination"
    } else if begins("write protection") {
        "Mutable Call In Static Context"
    } else if begins("return data") {
        "Out of bounds"
    } else if begins("insufficient balance") {
        "Insufficient balance for transfer"
    } else if begins("max call depth") {
        "Max call depth exceeded"
    } else if begins("contract address") {
        "Contract address collision"
    } else if begins("invalid code") {
        "Invalid code"
    } else if call.is_builtin {
        "Built-in failed"
    } else if begins("out of gas") || begins("max code size") || begins("contract creation") {
        "Out of gas"
    } else {
        error
    }
}

fn is_empty(account: &TracedAccount) -> bool {
    account.nonce == 0 && account.balance.is_zero() && account.code.is_empty()
}

/// What is different about something: `=` if nothing is.
fn change(is_same: bool, from: Json, to: Json) -> Json {
    if is_same {
        text("=")
    } else {
        object(vec![("*", object(vec![("from", from), ("to", to)]))])
    }
}

/// The accounts that the transaction has changed.
fn show_changes(accounts: &TracedAccounts) -> Json {
    let nothing = TracedAccount::default();
    let mut out = Vec::new();
    for (address, old) in &accounts.before {
        let new = match accounts.after.get(address) {
            Some(new) if !accounts.destroyed.contains(address) => new,
            _ => &nothing,
        };
        if let Some(change) = show_change(old, new) {
            out.push((to_hex(address), change));
        }
    }
    Json::Object(out)
}

fn show_change(old: &TracedAccount, new: &TracedAccount) -> Option<Json> {
    let (was_empty, is_gone) = (is_empty(old), is_empty(new));
    if was_empty && is_gone {
        return None;
    }
    if was_empty || is_gone {
        // All of it is new, or nothing is left.
        let (sign, account) = if was_empty { ("+", new) } else { ("-", old) };
        let one = |value: Json| object(vec![(sign, value)]);
        let mut slots = Vec::new();
        if was_empty {
            for (key, value) in &new.slots {
                if !value.is_zero() {
                    slots.push((word(key), one(text(&word(value)))));
                }
            }
        }
        return Some(object(vec![
            ("balance", one(wide(&account.balance))),
            ("code", one(data(&account.code))),
            ("nonce", one(quantity(account.nonce))),
            ("storage", Json::Object(slots)),
        ]));
    }
    let mut slots = Vec::new();
    for (key, old_value) in &old.slots {
        let new_value = new.slots.get(key).copied().unwrap_or(u256::ZERO);
        if new_value != *old_value {
            let (from, to) = (text(&word(old_value)), text(&word(&new_value)));
            slots.push((word(key), change(false, from, to)));
        }
    }
    let same_balance = old.balance == new.balance;
    let same_code = old.code == new.code;
    let same_nonce = old.nonce == new.nonce;
    if same_balance && same_code && same_nonce && slots.is_empty() {
        return None;
    }
    Some(object(vec![
        (
            "balance",
            change(same_balance, wide(&old.balance), wide(&new.balance)),
        ),
        ("code", change(same_code, data(&old.code), data(&new.code))),
        (
            "nonce",
            change(same_nonce, quantity(old.nonce), quantity(new.nonce)),
        ),
        ("storage", Json::Object(slots)),
    ]))
}

fn word(value: &U256) -> String {
    to_hex(&value.to_be_bytes())
}

/// The code of a call and its instructions, where each one that calls has the same of that
/// call in it. One tree for all of them would take much more memory than their text.
fn show_steps(own: &mut impl Stops, trace: &Trace) -> Answer {
    let mut makers: BTreeMap<usize, &TracedCall> = BTreeMap::new();
    for call in trace.calls.iter().skip(1) {
        if let Some(step) = call.step {
            if call.op != SELFDESTRUCT {
                makers.insert(step, call);
            }
        }
    }
    let own_code = match trace.calls.first() {
        Some(call) => code_of(call),
        None => &[],
    };
    let mut out = String::new();
    // How long the code of each call is that is open, and whether it has instructions yet.
    let mut open = vec![(own_code.len(), false)];
    start_code(&mut out, own_code);
    for (i, step) in trace.steps.iter().enumerate() {
        if own.must_stop() {
            return Err(stopped());
        }
        while open.len() > step.depth && open.len() > 1 {
            open.pop();
            out.push_str("]}}");
        }
        let (size, has_steps) = match open.last_mut() {
            Some(last) => last,
            None => break,
        };
        // Code that ends without STOP has none.
        if step.pc >= *size || was_refused(step) {
            continue;
        }
        if *has_steps {
            out.push(',');
        }
        *has_steps = true;
        let call = makers.get(&i);
        let mut cost = step.cost;
        if let Some(call) = call {
            if call.is_creation() && !was_kept(call) {
                cost = cost.wrapping_add(call.gas);
            }
        }
        out.push_str("{\"cost\":");
        out.push_str(&format!("{cost}"));
        out.push_str(",\"ex\":");
        out.push_str(&write(&show_effects(step.effects.as_ref())));
        out.push_str(",\"pc\":");
        out.push_str(&format!("{}", step.pc));
        out.push_str(",\"sub\":");
        match call {
            Some(call) if !was_kept(call) => {
                let code = code_of(call);
                start_code(&mut out, code);
                open.push((code.len(), false));
            }
            _ => out.push_str("null}"),
        }
    }
    while open.len() > 1 {
        open.pop();
        out.push_str("]}}");
    }
    out.push_str("]}");
    Ok(Json::Written(Arc::new(out)))
}

fn start_code(out: &mut String, code: &[u8]) {
    out.push_str("{\"code\":\"");
    out.push_str(&to_hex(code));
    out.push_str("\",\"ops\":[");
}

fn code_of(call: &TracedCall) -> &[u8] {
    if call.is_creation() {
        &call.input
    } else {
        &call.code
    }
}

/// Whether the interpreter hasn't even begun with an instruction.
fn was_refused(step: &Step) -> bool {
    step.error
        .as_ref()
        .is_some_and(|error| error.starts_with("stack ") || error.starts_with("invalid opcode"))
}

/// Whether a call hasn't started, so that its caller keeps the gas.
fn was_kept(call: &TracedCall) -> bool {
    call.error.as_ref().is_some_and(|error| {
        error.starts_with("max call depth") || error.starts_with("insufficient balance")
    })
}

fn show_effects(effects: Option<&Effects>) -> Json {
    let effects = match effects {
        Some(effects) => effects,
        None => return Json::Null,
    };
    let mut pushed = Vec::with_capacity(effects.pushed.len());
    for value in &effects.pushed {
        pushed.push(wide(value));
    }
    let memory = match &effects.memory {
        Some((start, bytes)) => object(vec![("data", data(bytes)), ("off", number(*start as u64))]),
        None => Json::Null,
    };
    let stored = match &effects.stored {
        Some((key, value)) => object(vec![("key", wide(key)), ("val", wide(value))]),
        None => Json::Null,
    };
    object(vec![
        ("mem", memory),
        ("push", Json::List(pushed)),
        ("store", stored),
        ("used", number(effects.gas)),
    ])
}
