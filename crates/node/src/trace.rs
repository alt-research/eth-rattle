// Showing what transactions do, step by step or call by call. The answers have the
// same form as those of go-ethereum's tracers.

use std::collections::BTreeMap;
use std::mem::take;
use std::sync::Arc;

use chain::{Changes, Transaction};
use evm::{
    Address, Fork, Hash, REVERTED, Step, Trace, TraceOptions, TracedAccount, TracedAccounts,
    TracedCall, instruction_name, is_known, unknown_name,
};
use hashes::keccak256;
use json::{Json, write};
use u256::U256;

use crate::answer::{Answer, Failure, broken, fail, parameter, to_hash, wrong};
use crate::calls::{read_with, refusal, required};
use crate::node::Node;
use crate::overrides::{read_accounts, read_block_of_call};
use crate::parity::{self, Place, Tree, show_error};
use crate::show::{data, object, quantity, text, wide};
use crate::users::{need_block, read_block, stopped};
use crate::visit::{Chain, Stops, Visit};

/// What to show of a transaction.
enum View {
    Steps,
    Calls(CallsView),
    FlatCalls(FlatView),
    Selectors,
    Accounts(AccountsView),
    Nothing,
    /// Each with its name.
    Several(Vec<(String, View)>),
}

#[derive(Clone, Copy)]
struct CallsView {
    /// Only the transaction's own call.
    only_first: bool,
    with_logs: bool,
}

#[derive(Clone, Copy)]
struct FlatView {
    /// With the errors' names of Parity's client.
    with_its_errors: bool,
    with_builtins: bool,
}

/// What to show of the accounts that a transaction looks at.
#[derive(Clone, Copy)]
struct AccountsView {
    /// Only what has changed, with what it was before.
    only_changes: bool,
    with_empty: bool,
    with_code: bool,
    with_storage: bool,
}

// Reading what somebody wants to see.

fn is_on(options: &Json, name: &str) -> Result<bool, Failure> {
    match options.get(name) {
        None | Some(Json::Null) => Ok(false),
        Some(Json::Bool(value)) => Ok(*value),
        Some(_) => Err(wrong(name)),
    }
}

fn read_options(value: Option<&Json>) -> Result<(View, TraceOptions), Failure> {
    let empty = Json::Null;
    let value = match value {
        None => &empty,
        Some(value @ (Json::Null | Json::Object(_))) => value,
        Some(_) => return Err(wrong("the options of the trace")),
    };
    let tracer = match value.get("tracer") {
        None | Some(Json::Null) => "",
        Some(Json::Text(name)) => name.as_str(),
        Some(_) => return Err(wrong("the tracer")),
    };
    let own = value.get("tracerConfig").unwrap_or(&empty);
    let mut options = TraceOptions::default();
    if !tracer.is_empty() {
        let view = read_tracer(tracer, own, &mut options)?;
        return Ok((view, options));
    }
    options.steps = true;
    options.stack = !is_on(value, "disableStack")?;
    options.storage = !is_on(value, "disableStorage")?;
    options.memory = is_on(value, "enableMemory")?;
    options.returned = is_on(value, "enableReturnData")?;
    options.limit = match value.get("limit") {
        None | Some(Json::Null) => 0,
        Some(Json::Number(number)) => number.parse().map_err(|_| wrong("the limit"))?,
        Some(_) => return Err(wrong("the limit")),
    };
    Ok((View::Steps, options))
}

/// Finds a tracer by its name, and adds what it needs to the options.
fn read_tracer(name: &str, own: &Json, options: &mut TraceOptions) -> Result<View, Failure> {
    Ok(match name {
        "callTracer" => {
            let view = CallsView {
                only_first: is_on(own, "onlyTopCall")?,
                with_logs: is_on(own, "withLog")?,
            };
            options.nested |= !view.only_first;
            options.logs |= view.with_logs;
            View::Calls(view)
        }
        "flatCallTracer" => {
            options.nested = true;
            View::FlatCalls(FlatView {
                with_its_errors: is_on(own, "convertParityErrors")?,
                with_builtins: is_on(own, "includePrecompiles")?,
            })
        }
        "4byteTracer" => {
            options.nested = true;
            View::Selectors
        }
        "noopTracer" => View::Nothing,
        "muxTracer" => {
            let members = match own {
                Json::Object(members) => members,
                _ => return Err(wrong("the tracers")),
            };
            let mut views: Vec<(String, View)> = Vec::new();
            for (name, own) in members {
                // So the answer can't grow much larger than the trace.
                if name == "muxTracer" || views.iter().any(|(other, _)| other == name) {
                    return Err(wrong("the tracers"));
                }
                views.push((name.clone(), read_tracer(name, own, options)?));
            }
            View::Several(views)
        }
        "prestateTracer" => {
            options.accounts = true;
            let view = AccountsView {
                only_changes: is_on(own, "diffMode")?,
                with_empty: is_on(own, "includeEmpty")?,
                with_code: !is_on(own, "disableCode")?,
                with_storage: !is_on(own, "disableStorage")?,
            };
            if view.only_changes && view.with_empty {
                return Err(wrong("diffMode has no empty accounts"));
            }
            View::Accounts(view)
        }
        _ => return Err(fail(-32000, "this tracer isn't known here")),
    })
}

// The methods.

/// A call that somebody wants to see.
pub struct Tracing {
    call: Transaction,
    changes: Changes,
    fork: Fork,
    view: View,
    options: TraceOptions,
}

/// Reads `debug_traceCall`, and after which block that is. What is to be different before the
/// call is in its options.
pub fn read_trace(chain: &impl Chain, parameters: &[Json]) -> Result<(Tracing, Hash), Failure> {
    let value = parameter(parameters, 0, "the call")?;
    let at = chain.need(parameters.get(1))?;
    let (view, options) = read_options(parameters.get(2))?;
    let empty = Json::Null;
    let own = parameters.get(2).unwrap_or(&empty);
    if own.get("txIndex").is_some_and(|index| *index != Json::Null) {
        return Err(wrong("txIndex isn't supported here"));
    }
    let accounts = read_accounts(own.get("stateOverrides").unwrap_or(&empty))?;
    let block = read_block_of_call(own.get("blockOverrides").unwrap_or(&empty))?;
    let (call, changes, fork) = read_with(chain, value, &at, accounts, block)?;
    let tracing = Tracing {
        call: call.transaction,
        changes,
        fork,
        view,
        options,
    };
    Ok((tracing, at))
}

impl Tracing {
    pub fn answer(self, visit: &mut Visit) -> Answer {
        let trace = visit
            .trace_attempt(&self.changes, &self.call, &self.options)
            .map_err(refusal)?;
        show(visit, &self.view, &self.options, self.fork, trace, None)
    }
}

/// `debug_traceTransaction`.
pub fn trace_transaction(node: &mut Node, parameters: &[Json]) -> Answer {
    let hash = to_hash(parameter(parameters, 0, "the hash")?)?;
    let (view, options) = read_options(parameters.get(1))?;
    let (block, index) = match node.find_transaction(&hash) {
        Some(found) => found,
        None => return Err(fail(-32000, "this transaction isn't in the chain")),
    };
    let (fork, traces) = trace_block(node, &block, Some(index), &options)?;
    let place = Place {
        block,
        number: node.block(&block).map_or(0, |known| known.header.number),
        transaction: Some((hash, index)),
    };
    match traces.into_iter().next() {
        Some(trace) => show(node, &view, &options, fork, trace, Some(&place)),
        None => Err(fail(-32000, "this transaction isn't in the chain")),
    }
}

/// `debug_traceBlockByNumber` and `debug_traceBlockByHash`.
pub fn trace_whole_block(node: &mut Node, method: &str, parameters: &[Json]) -> Answer {
    let name = parameter(parameters, 0, "the block")?;
    let is_hash = method == "debug_traceBlockByHash";
    if is_hash {
        to_hash(name)?;
    } else if name.text().is_none_or(|name| {
        !name.starts_with("0x") && name.starts_with(|c: char| c.is_ascii_digit())
    }) {
        return Err(wrong("the block"));
    }
    let block = need_block(node, Some(name))?;
    let (view, options) = read_options(parameters.get(1))?;
    let (fork, traces) = trace_block(node, &block, None, &options)?;
    let transactions = match read_block(node, &block)? {
        Some((body, _)) => body.transactions,
        None => Vec::new(),
    };
    let mut place = Place {
        block,
        number: node.block(&block).map_or(0, |known| known.header.number),
        transaction: None,
    };
    let mut out = Vec::with_capacity(traces.len());
    for (i, (raw, trace)) in transactions.iter().zip(traces).enumerate() {
        let hash = chain::transaction_hash(raw, fork);
        place.transaction = Some((hash, i));
        let shown = show(node, &view, &options, fork, trace, Some(&place))?;
        out.push(object(vec![("txHash", data(&hash)), ("result", shown)]));
    }
    Ok(Json::List(out))
}

pub fn trace_block(
    node: &mut Node,
    block: &Hash,
    only: Option<usize>,
    options: &TraceOptions,
) -> Result<(Fork, Vec<Trace>), Failure> {
    let (fork, parent) = match node.block(block) {
        Some(known) if *block != node.first => (known.fork, known.header.parent_hash),
        _ => return Err(fail(-32000, "the first block can't be traced")),
    };
    let stored = match node.body(block).map_err(broken)? {
        Some(stored) => stored,
        None => return Err(fail(-32000, "this block isn't known")),
    };
    match node.trace_block(&parent, &stored.block, only, options) {
        Some(Ok(traces)) => Ok((fork, traces)),
        Some(Err(error)) => Err(refusal(error)),
        None => Err(fail(-32000, "the state before this block isn't kept")),
    }
}

// Showing it.

pub fn number(value: u64) -> Json {
    Json::Number(format!("{value}"))
}

pub fn too_large() -> Failure {
    fail(
        -32000,
        "the trace is too large: set a limit, or ask for less of it",
    )
}

/// Shows a trace. That can take longer than the transaction, so it stops like that.
fn show(
    own: &mut impl Stops,
    view: &View,
    options: &TraceOptions,
    fork: Fork,
    trace: Trace,
    place: Option<&Place>,
) -> Answer {
    if trace.is_full {
        return Err(too_large());
    }
    match view {
        View::Steps => steps(own, options, fork, trace),
        View::Several(views) => {
            let mut members = Vec::with_capacity(views.len());
            for (name, view) in views {
                members.push((name.clone(), show_one(own, view, fork, &trace, place)?));
            }
            Ok(Json::Object(members))
        }
        _ => show_one(own, view, fork, &trace, place),
    }
}

fn show_one(
    own: &mut impl Stops,
    view: &View,
    fork: Fork,
    trace: &Trace,
    place: Option<&Place>,
) -> Answer {
    Ok(match view {
        View::Calls(view) => calls(own, *view, fork, trace)?,
        View::FlatCalls(view) => flat_calls(own, *view, trace, place)?,
        View::Selectors => selectors(trace),
        View::Accounts(view) => accounts(view, &trace.accounts),
        View::Nothing => Json::Object(Vec::new()),
        // These are never inside others.
        View::Steps | View::Several(_) => Json::Null,
    })
}

/// What the default tracer shows.
fn steps(own: &mut impl Stops, options: &TraceOptions, fork: Fork, mut trace: Trace) -> Answer {
    let gas = trace.gas;
    let mut output = Vec::new();
    let mut is_failed = false;
    if let Some(call) = take(&mut trace.calls).into_iter().next() {
        output = call.output;
        is_failed = call.error.is_some();
    }
    // One tree for all steps would take much more memory than their text.
    let mut out = String::from("[");
    for step in take(&mut trace.steps) {
        if own.must_stop() {
            return Err(stopped());
        }
        if out.len() > 1 {
            out.push(',');
        }
        out.push_str(&write(&show_step(options, fork, &step)));
    }
    out.push(']');
    let mut members = vec![
        ("gas", number(gas.paid)),
        ("failed", Json::Bool(is_failed)),
        ("returnValue", data(&output)),
        ("structLogs", Json::Written(Arc::new(out))),
    ];
    if fork >= Fork::Amsterdam {
        members.push(("regularGasUsed", number(gas.gas)));
        members.push(("stateGasUsed", number(gas.state_gas)));
        members.push(("gasRefund", number(gas.refund)));
    }
    Ok(object(members))
}

fn show_step(options: &TraceOptions, fork: Fork, step: &Step) -> Json {
    let name = match instruction_name(fork, step.op) {
        Some(name) if is_known(fork, step.op) || step.op == 0xfe => name,
        _ => unknown_name(step.op),
    };
    // One that halts takes all that is left, which isn't a price.
    let cost = if step.error.is_some() { 0 } else { step.cost };
    let mut members = vec![
        ("pc", number(step.pc as u64)),
        ("op", Json::Text(name)),
        ("gas", number(step.gas)),
        ("gasCost", number(cost)),
        ("depth", number(step.depth as u64)),
    ];
    if step.state_cost != 0 {
        let cost = Json::Number(format!("{}", step.state_cost));
        members.push(("stateGasCost", cost));
    }
    if step.reservoir != 0 {
        members.push(("stateGasReservoir", number(step.reservoir)));
    }
    if let Some(error) = &step.error {
        members.push(("error", text(error)));
    }
    if options.stack {
        let mut items = Vec::with_capacity(step.stack.len());
        for item in &step.stack {
            items.push(wide(item));
        }
        members.push(("stack", Json::List(items)));
    }
    if !step.returned.is_empty() {
        members.push(("returnData", data(&step.returned)));
    }
    if !step.memory.is_empty() {
        let mut words = Vec::with_capacity(step.memory.len() / 32);
        for word in step.memory.chunks(32) {
            words.push(data(word));
        }
        members.push(("memory", Json::List(words)));
    }
    if let Some(slots) = &step.storage {
        members.push(("storage", show_slots(slots)));
    }
    if step.refund != 0 {
        members.push(("refund", number(step.refund)));
    }
    object(members)
}

fn show_slots(slots: &BTreeMap<U256, U256>) -> Json {
    let mut out = Vec::with_capacity(slots.len());
    for (key, value) in slots {
        out.push((json::to_hex(&key.to_be_bytes()), data(&value.to_be_bytes())));
    }
    Json::Object(out)
}

/// What `callTracer` shows: the transaction's call, with those that it made in it.
fn calls(own: &mut impl Stops, view: CallsView, fork: Fork, trace: &Trace) -> Answer {
    let gas = trace.gas;
    let mut count = trace.calls.len();
    if view.only_first && count > 1 {
        count = 1;
    }
    // A log counts only if no call around it has failed.
    let mut lost = Vec::with_capacity(count);
    for call in &trace.calls[..count] {
        let is_inside = match call.parent {
            Some(parent) => lost[parent],
            None => false,
        };
        lost.push(is_inside || call.error.is_some());
    }
    // Each call comes after the one that made it, so from the end on all that it
    // has made is there already, the last one first.
    let mut inside: Vec<Vec<Json>> = Vec::new();
    inside.resize(count, Vec::new());
    let mut place = count;
    while place > 0 {
        if own.must_stop() {
            return Err(stopped());
        }
        place -= 1;
        let call = &trace.calls[place];
        let mut members = show_call(fork, call, view.with_logs && !lost[place]);
        let mut made = std::mem::take(&mut inside[place]);
        if !made.is_empty() {
            made.reverse();
            members.push(("calls", Json::List(made)));
        }
        match call.parent {
            Some(parent) => inside[parent].push(object(members)),
            None => {
                if fork >= Fork::Amsterdam && place == 0 {
                    members.push(("regularGasUsed", quantity(gas.gas)));
                    members.push(("stateGasUsed", quantity(gas.state_gas)));
                    members.push(("gasRefund", quantity(gas.refund)));
                }
                return Ok(object(members));
            }
        }
    }
    Ok(Json::Null)
}

fn show_call(fork: Fork, call: &TracedCall, with_logs: bool) -> Vec<(&'static str, Json)> {
    let mut members = vec![
        (
            "type",
            Json::Text(instruction_name(fork, call.op).unwrap_or_default()),
        ),
        ("from", data(&call.from)),
        ("gas", quantity(call.gas)),
        ("gasUsed", quantity(call.gas_used)),
        ("input", data(&call.input)),
    ];
    if let Some(to) = &call.to {
        members.push(("to", data(to)));
    }
    // STATICCALL has no value.
    if call.op != 0xfa {
        members.push(("value", wide(&call.value)));
    }
    if !call.output.is_empty() {
        members.push(("output", data(&call.output)));
    }
    if let Some(error) = &call.error {
        members.push(("error", text(error)));
        if error.as_str() == REVERTED {
            if let Some(reason) = revert_reason(&call.output) {
                members.push(("revertReason", Json::Text(reason)));
            }
        }
    }
    if with_logs && !call.logs.is_empty() {
        let mut logs = Vec::with_capacity(call.logs.len());
        for log in &call.logs {
            let mut topics = Vec::with_capacity(log.log.topics.len());
            for topic in &log.log.topics {
                topics.push(data(topic));
            }
            logs.push(object(vec![
                ("address", data(&log.log.address)),
                ("topics", Json::List(topics)),
                ("data", data(&log.log.data)),
                ("index", quantity(log.index as u64)),
                ("position", quantity(log.position as u64)),
            ]));
        }
        members.push(("logs", Json::List(logs)));
    }
    members
}

/// What Solidity says about a failure, with `require` or for its own checks.
fn revert_reason(output: &[u8]) -> Option<String> {
    if let Some(reason) = required(output) {
        return (!reason.is_empty()).then_some(reason);
    }
    if output.len() < 36 || output[..4] != [0x4e, 0x48, 0x7b, 0x71] {
        return None;
    }
    let code = U256::from_be_slice(&output[4..36]);
    let name = match code.to_u64() {
        Some(0x00) => "generic panic",
        Some(0x01) => "assert(false)",
        Some(0x11) => "arithmetic underflow or overflow",
        Some(0x12) => "division or modulo by zero",
        Some(0x21) => "enum overflow",
        Some(0x22) => "invalid encoded storage byte array accessed",
        Some(0x31) => "out-of-bounds array access; popped on an empty array",
        Some(0x32) => "out-of-bounds access of an array or bytesN",
        Some(0x41) => "out of memory",
        Some(0x51) => "uninitialized function",
        _ => return Some(format!("unknown panic code: {}", hex_of(&code))),
    };
    Some(String::from(name))
}

fn hex_of(value: &U256) -> String {
    match wide(value) {
        Json::Text(digits) => digits,
        _ => String::new(),
    }
}

/// What `flatCallTracer` shows: the calls in the form of Parity's client, but with the gas of
/// the whole transaction in its own call.
fn flat_calls(
    own: &mut impl Stops,
    view: FlatView,
    trace: &Trace,
    place: Option<&Place>,
) -> Answer {
    let is_shown = |call: &TracedCall| {
        view.with_builtins
            || !call.is_builtin
            || call.parent.is_none()
            || !matches!(call.op, 0xf1 | 0xfa)
    };
    let tree = Tree::new(&trace.calls, is_shown);
    let mut out = Vec::with_capacity(trace.calls.len());
    for (i, call) in trace.calls.iter().enumerate() {
        if own.must_stop() {
            return Err(stopped());
        }
        if !is_shown(call) {
            continue;
        }
        let mut members = parity::show_call(call, call.gas, call.gas_used);
        members.retain(|(name, value)| *name != "error" && *value != Json::Null);
        if call.is_creation() && call.error.as_deref() == Some(REVERTED) {
            members.retain(|(name, _)| *name != "result");
            let result = vec![
                ("gasUsed", quantity(call.gas_used)),
                ("code", data(&call.output)),
            ];
            members.push(("result", object(result)));
        }
        if let Some(error) = &call.error {
            let error = if view.with_its_errors {
                show_error(call, error)
            } else {
                error
            };
            members.push(("error", text(error)));
        }
        members.push(("subtraces", number(tree.counts[i])));
        members.push(("traceAddress", tree.way(&trace.calls, i)));
        match place {
            Some(place) => place.add_to(&mut members),
            None => {
                members.push(("blockHash", Json::Null));
                members.push(("blockNumber", number(0)));
                members.push(("transactionHash", Json::Null));
                members.push(("transactionPosition", number(0)));
            }
        }
        out.push(object(members));
    }
    Ok(Json::List(out))
}

/// What `4byteTracer` shows: the functions that calls name, each with the size of its
/// arguments, and how often that has come up.
fn selectors(trace: &Trace) -> Json {
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    for call in &trace.calls {
        let is_call = matches!(call.op, 0xf1 | 0xf2 | 0xf4 | 0xfa);
        if !is_call || call.is_builtin || call.input.len() < 4 {
            continue;
        }
        let selector = json::to_hex(&call.input[..4]);
        let name = format!("{selector}-{}", call.input.len() - 4);
        *counts.entry(name).or_insert(0) += 1;
    }
    let mut out = Vec::with_capacity(counts.len());
    for (name, count) in counts {
        out.push((name, number(count)));
    }
    Json::Object(out)
}

// What `prestateTracer` shows.

fn accounts(view: &AccountsView, accounts: &TracedAccounts) -> Json {
    if view.only_changes {
        return changes(view, accounts);
    }
    let mut out = Vec::new();
    for (address, account) in &accounts.before {
        if view.with_empty || !is_empty(account) {
            out.push((address, show_account(view, account, &account.slots)));
        }
    }
    by_address(out)
}

fn by_address(accounts: Vec<(&Address, Json)>) -> Json {
    let mut out = Vec::with_capacity(accounts.len());
    for (address, account) in accounts {
        out.push((json::to_hex(address), account));
    }
    Json::Object(out)
}

fn is_empty(account: &TracedAccount) -> bool {
    account.nonce == 0 && account.balance.is_zero() && account.code.is_empty()
}

/// An account with some of its slots. What is zero isn't shown, but for the balance.
fn show_account(
    view: &AccountsView,
    account: &TracedAccount,
    slots: &BTreeMap<U256, U256>,
) -> Json {
    let mut members = vec![("balance", wide(&account.balance))];
    if account.nonce != 0 {
        members.push(("nonce", number(account.nonce)));
    }
    if !account.code.is_empty() {
        if view.with_code {
            members.push(("code", data(&account.code)));
        }
        members.push(("codeHash", data(&keccak256(&account.code))));
    }
    if view.with_storage && !slots.is_empty() {
        members.push(("storage", show_slots(slots)));
    }
    object(members)
}

/// The accounts that have changed, as they were, and what is new about them.
fn changes(view: &AccountsView, accounts: &TracedAccounts) -> Json {
    let mut before = Vec::new();
    let mut after = Vec::new();
    for (address, old) in &accounts.before {
        if accounts.destroyed.contains(address) {
            if !is_empty(old) {
                before.push((address, show_account(view, old, &old.slots)));
            }
            continue;
        }
        let new = match accounts.after.get(address) {
            Some(new) => new,
            None => continue,
        };
        let mut members = Vec::new();
        if new.balance != old.balance {
            members.push(("balance", wide(&new.balance)));
        }
        if new.nonce != old.nonce {
            members.push(("nonce", number(new.nonce)));
        }
        if new.code != old.code {
            if view.with_code {
                members.push(("code", data(&new.code)));
            }
            members.push(("codeHash", data(&keccak256(&new.code))));
        }
        let (mut old_slots, mut new_slots) = (BTreeMap::new(), BTreeMap::new());
        let mut is_changed = !members.is_empty();
        for (key, old_value) in &old.slots {
            let new_value = new.slots.get(key).copied().unwrap_or(u256::ZERO);
            if new_value == *old_value || !view.with_storage {
                continue;
            }
            is_changed = true;
            if !old_value.is_zero() {
                old_slots.insert(*key, *old_value);
            }
            if !new_value.is_zero() {
                new_slots.insert(*key, new_value);
            }
        }
        if !is_changed {
            continue;
        }
        if !new_slots.is_empty() {
            members.push(("storage", show_slots(&new_slots)));
        }
        after.push((address, object(members)));
        if !is_empty(old) {
            before.push((address, show_account(view, old, &old_slots)));
        }
    }
    object(vec![
        ("post", by_address(after)),
        ("pre", by_address(before)),
    ])
}
