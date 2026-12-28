// Answering requests of JSON-RPC, and the methods for the consensus layer.

use std::time::Instant;

use chain::decode_block;
use curves::CELLS;
use engine::{
    Ahead, PayloadError, Underway, gives, read_attributes, read_forkchoice, read_payload,
};
use evm::{Address, Hash, Stop};
use json::{Json, to_hex};
use u256::U256;

use crate::events::Subscriptions;
use crate::node::{Choice, Node, Status};
use crate::pages::Plan;
use crate::show;
use crate::show::{data, object, text};
use crate::users::{encoded_witness, for_users, plan};
use crate::visit;
use crate::visit::stopped;

/// The methods for the consensus layer. It asks for them by name before it uses
/// them.
const ENGINE_METHODS: [&str; 35] = [
    "engine_exchangeCapabilities",
    "engine_exchangeTransitionConfigurationV1",
    "engine_getClientVersionV1",
    "engine_newPayloadV1",
    "engine_newPayloadV2",
    "engine_newPayloadV3",
    "engine_newPayloadV4",
    "engine_newPayloadV5",
    "engine_newPayloadV6",
    "engine_newPayloadWithWitnessV1",
    "engine_newPayloadWithWitnessV2",
    "engine_newPayloadWithWitnessV3",
    "engine_newPayloadWithWitnessV4",
    "engine_newPayloadWithWitnessV5",
    "engine_newPayloadWithWitnessV6",
    "engine_forkchoiceUpdatedV1",
    "engine_forkchoiceUpdatedV2",
    "engine_forkchoiceUpdatedV3",
    "engine_forkchoiceUpdatedV4",
    "engine_forkchoiceUpdatedV5",
    "engine_getPayloadV1",
    "engine_getPayloadV2",
    "engine_getPayloadV3",
    "engine_getPayloadV4",
    "engine_getPayloadV5",
    "engine_getPayloadV6",
    "engine_getPayloadBodiesByHashV1",
    "engine_getPayloadBodiesByHashV2",
    "engine_getPayloadBodiesByRangeV1",
    "engine_getPayloadBodiesByRangeV2",
    "engine_getBlobsV1",
    "engine_getBlobsV2",
    "engine_getBlobsV3",
    "engine_getBlobsV4",
    "engine_getInclusionListV1",
];

pub const NAME: &str = "eth-rattle";
pub const VERSION: &str = "0.3.0";

/// What this client calls itself.
pub fn client_name() -> String {
    format!("{NAME}/v{VERSION}")
}

const MOST_BODIES: u64 = 1024;
/// How many blobs the consensus layer can ask for at once.
const MOST_BLOBS: usize = 128;
/// How many requests can come at once.
pub const MOST_IN_BATCH: usize = 100;

/// An error of JSON-RPC.
#[derive(Debug)]
pub struct Failure {
    pub code: i64,
    pub message: String,
    /// What a call has returned that has failed.
    pub data: Option<Vec<u8>>,
}

pub type Answer = Result<Json, Failure>;

pub fn fail(code: i64, message: &str) -> Failure {
    Failure {
        code,
        message: String::from(message),
        data: None,
    }
}

pub fn wrong(name: &str) -> Failure {
    fail(-32602, &format!("invalid parameters: {name}"))
}

impl From<PayloadError> for Failure {
    fn from(error: PayloadError) -> Failure {
        let code = error.code().unwrap_or(-32602);
        fail(code, &format!("{error:?}"))
    }
}

/// The node itself has a problem.
pub fn broken(message: String) -> Failure {
    Failure {
        code: -32000,
        message,
        data: None,
    }
}

/// An answer, or what is left to do for one. That needs no node, so that others can have it.
pub enum Reply {
    Ready(Json),
    /// With the number that the request has.
    Planned(Json, Plan),
}

impl Reply {
    /// Does the rest. If that had to stop for the consensus layer, this fails with what to say
    /// if nobody asks again.
    pub fn finish(self) -> Result<Json, Json> {
        let (id, plan) = match self {
            Reply::Ready(answer) => return Ok(answer),
            Reply::Planned(id, plan) => (id, plan),
        };
        match plan.finish() {
            Ok(answer) => Ok(wrap(id, answer)),
            Err(Stop::Time) => Ok(wrap(id, Err(stopped(Stop::Time)))),
            Err(Stop::Waiting) => Err(wrap(id, Err(stopped(Stop::Waiting)))),
        }
    }

    /// The same for somebody who has the node.
    fn finish_at(self, node: &mut Node) -> Json {
        self.finish().unwrap_or_else(|answer| {
            node.has_stopped = true;
            answer
        })
    }
}

/// Whether a request is for a call, which can take long and needs the node only at the start.
pub fn is_call(request: &Json) -> bool {
    let method = request.get("method").and_then(Json::text);
    // Whoever wants a transaction filled in mostly wants an estimate.
    method.is_some_and(|name| visit::is_call(name) || name == "eth_fillTransaction")
}

/// Whether the answer can also take much memory, so that there shouldn't be many at once.
pub fn is_large(request: &Json) -> bool {
    match request.get("method").and_then(Json::text) {
        // Each has a copy of the pool.
        Some("txpool_content" | "txpool_contentFrom" | "txpool_inspect") => true,
        Some("debug_getBadBlocks") => true,
        Some(method) => visit::is_large(method),
        None => false,
    }
}

/// Answers a parsed request. Only who is trusted can use the methods for the
/// consensus layer. What is worth a line in the log goes to `news`.
pub fn respond(node: &mut Node, request: &Json, is_trusted: bool, news: &mut Vec<String>) -> Json {
    answer(node, request, is_trusted, None, None, news).finish_at(node)
}

/// The same for the consensus layer. `payload` is what others have begun to read, so that the
/// node isn't needed for that.
pub fn respond_to_consensus(
    node: &mut Node,
    request: &Json,
    payload: Option<Underway>,
    news: &mut Vec<String>,
) -> Reply {
    node.stop_rehearsal();
    node.quick().take_back();
    let ahead = payload.and_then(|payload| {
        node.expect(&payload);
        payload.finish()
    });
    let answer = answer(node, request, true, ahead, None, news);
    node.expect_nothing();
    answer
}

/// Answers a request of a user who can also subscribe to news.
pub fn respond_to(node: &mut Node, request: &Json, subscriptions: &mut Subscriptions) -> Json {
    begin(node, request, Some(subscriptions)).finish_at(node)
}

/// Does the part of an answer to a user that needs the node.
pub fn begin(node: &mut Node, request: &Json, subscriptions: Option<&mut Subscriptions>) -> Reply {
    answer(node, request, false, None, subscriptions, &mut Vec::new())
}

/// Whether a method changes what the node does for everybody. Geth and Nethermind keep these
/// from users too, unless their owner wants something else.
fn is_for_managers(method: &str) -> bool {
    matches!(method, "admin_addPeer" | "admin_prune")
}

fn answer(
    node: &mut Node,
    request: &Json,
    is_trusted: bool,
    ahead: Option<Ahead>,
    subscriptions: Option<&mut Subscriptions>,
    news: &mut Vec<String>,
) -> Reply {
    node.has_stopped = false;
    let id = match request.get("id") {
        Some(id) => id.clone(),
        None => Json::Null,
    };
    let method = match request.get("method") {
        Some(Json::Text(method)) => method.as_str(),
        _ => "",
    };
    let parameters = match request.get("params") {
        Some(parameters) => parameters.items(),
        None => &[],
    };
    let has_id = !matches!(id, Json::List(_) | Json::Object(_));
    let answer = if method.is_empty() || !has_id {
        Err(fail(-32600, "not a request"))
    } else if method.starts_with("engine_") {
        if is_trusted {
            let answer = for_consensus(node, method, parameters, ahead, news);
            if let Err(failure) = &answer {
                news.push(format!("{method}: {}", failure.message));
            }
            answer
        } else {
            Err(fail(-32601, "this method is only on the other port"))
        }
    } else if !is_trusted && !node.lets_users_manage && is_for_managers(method) {
        let message = "this method is only on the other port, or with --admin on";
        Err(fail(-32601, message))
    } else {
        match subscriptions {
            Some(subscriptions) if method == "eth_subscribe" || method == "eth_unsubscribe" => {
                subscriptions.answer(node, method, parameters)
            }
            _ => {
                let is_long = is_long(method);
                if is_long {
                    node.start_question();
                }
                let planned = plan(node, method, parameters);
                let answer = match planned {
                    Some(planned) => planned,
                    None => for_users(node, method, parameters).map(Plan::Ready),
                };
                let stop = match is_long {
                    true => node.end_question(),
                    false => None,
                };
                match (stop, answer) {
                    (None, Ok(Plan::Ready(answer))) => Ok(answer),
                    (None, Ok(plan)) => return Reply::Planned(id, plan),
                    (None, Err(failure)) => Err(failure),
                    (Some(stop), _) => Err(stopped(stop)),
                }
            }
        }
    };
    Reply::Ready(wrap(id, answer))
}

/// The answer to a request with this number.
pub(crate) fn wrap(id: Json, answer: Answer) -> Json {
    let last = match answer {
        Ok(result) => ("result", result),
        Err(failure) => {
            let mut error = vec![
                ("code", Json::Number(format!("{}", failure.code))),
                ("message", Json::Text(failure.message)),
            ];
            if let Some(bytes) = &failure.data {
                error.push(("data", data(bytes)));
            }
            ("error", object(error))
        }
    };
    object(vec![("jsonrpc", text("2.0")), ("id", id), last])
}

/// Whether an answer can take long. Such a question changes nothing, so it can stop and be
/// asked again.
fn is_long(method: &str) -> bool {
    matches!(
        method,
        "eth_fillTransaction" | "eth_getLogs" | "eth_getFilterLogs" | "eth_feeHistory"
    ) || (method.starts_with("debug_") || method.starts_with("trace_")) && !visit::is_call(method)
}

pub fn parameter<'a>(
    parameters: &'a [Json],
    index: usize,
    name: &str,
) -> Result<&'a Json, Failure> {
    if index < parameters.len() {
        Ok(&parameters[index])
    } else {
        Err(wrong(name))
    }
}

/// The bytes that some hexadecimal text stands for, which has to begin with `0x`.
fn strict_bytes(value: &Json) -> Option<Vec<u8>> {
    if value.text()?.starts_with("0x") {
        value.bytes()
    } else {
        None
    }
}

/// The same, with two digits for each byte.
fn whole_bytes(value: &Json) -> Option<Vec<u8>> {
    if value.text()?.len() % 2 == 0 {
        strict_bytes(value)
    } else {
        None
    }
}

pub fn to_bytes(value: &Json, name: &str) -> Result<Vec<u8>, Failure> {
    whole_bytes(value).ok_or(wrong(name))
}

pub fn to_hash(value: &Json) -> Result<Hash, Failure> {
    match whole_bytes(value) {
        Some(bytes) if bytes.len() == 32 => {
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&bytes);
            Ok(hash)
        }
        _ => Err(wrong("a hash")),
    }
}

pub fn to_address(value: &Json) -> Result<Address, Failure> {
    match whole_bytes(value) {
        Some(bytes) if bytes.len() == 20 => {
            let mut address = [0u8; 20];
            address.copy_from_slice(&bytes);
            Ok(address)
        }
        _ => Err(wrong("an address")),
    }
}

pub fn to_wide(value: &Json, name: &str) -> Result<U256, Failure> {
    match strict_bytes(value) {
        Some(bytes) if bytes.len() <= 32 => Ok(U256::from_be_slice(&bytes)),
        _ => Err(wrong(name)),
    }
}

pub fn to_number(value: &Json) -> Result<u64, Failure> {
    match strict_bytes(value) {
        Some(bytes) if !bytes.is_empty() && bytes.len() <= 8 => {
            let number = U256::from_be_slice(&bytes);
            number.to_u64().ok_or(wrong("a number"))
        }
        _ => Err(wrong("a number")),
    }
}

// For the consensus layer.

/// Splits the version off the name of a method.
fn version_of(method: &str) -> (&str, u64) {
    let bytes = method.as_bytes();
    let size = bytes.len();
    if size > 2 && bytes[size - 2] == b'V' && bytes[size - 1] > b'0' && bytes[size - 1] <= b'9' {
        (&method[..size - 2], (bytes[size - 1] - b'0') as u64)
    } else {
        (method, 0)
    }
}

fn for_consensus(
    node: &mut Node,
    method: &str,
    parameters: &[Json],
    ahead: Option<Ahead>,
    news: &mut Vec<String>,
) -> Answer {
    if !ENGINE_METHODS.contains(&method) {
        return Err(fail(-32601, "this method doesn't exist"));
    }
    let (name, version) = version_of(method);
    match name {
        "engine_newPayload" => new_payload(node, version, parameters, ahead, false, news),
        "engine_newPayloadWithWitness" => new_payload(node, version, parameters, ahead, true, news),
        "engine_forkchoiceUpdated" => forkchoice(node, version, parameters, news),
        "engine_getPayload" => get_payload(node, version, parameters, news),
        "engine_getPayloadBodiesByHash" => {
            let mut out = Vec::new();
            let hashes = parameter(parameters, 0, "the hashes")?.items();
            if hashes.len() as u64 > MOST_BODIES {
                return Err(fail(-38004, "too many bodies"));
            }
            for hash in hashes {
                out.push(body(node, version, &to_hash(hash)?)?);
            }
            Ok(Json::List(out))
        }
        "engine_getPayloadBodiesByRange" => {
            let start = to_number(parameter(parameters, 0, "the start")?)?;
            let count = to_number(parameter(parameters, 1, "the count")?)?;
            if start == 0 || count == 0 {
                return Err(wrong("the range"));
            }
            if count > MOST_BODIES {
                return Err(fail(-38004, "too many bodies"));
            }
            let last = node.head_header().number;
            let mut out = Vec::new();
            let mut number = start;
            while number <= last && number - start < count {
                match node.at_number(number) {
                    Some(hash) => out.push(body(node, version, &hash)?),
                    None => out.push(Json::Null),
                }
                number += 1;
            }
            Ok(Json::List(out))
        }
        "engine_getInclusionList" => {
            let mut out = Vec::new();
            for raw in node.list() {
                out.push(data(&raw));
            }
            Ok(Json::List(out))
        }
        "engine_getBlobs" => get_blobs(node, version, parameters),
        "engine_getClientVersion" => Ok(Json::List(vec![object(vec![
            ("code", text("RA")),
            ("name", text(NAME)),
            ("version", text(VERSION)),
            ("commit", text("0x00000000")),
        ])])),
        "engine_exchangeTransitionConfiguration" => {
            Ok(parameter(parameters, 0, "the configuration")?.clone())
        }
        _ => {
            let mut out = Vec::new();
            for known in &ENGINE_METHODS {
                if *known != "engine_exchangeCapabilities" {
                    out.push(text(known));
                }
            }
            Ok(Json::List(out))
        }
    }
}

fn status(name: &str, last_valid: Option<Hash>, reason: Option<String>) -> Json {
    object(vec![
        ("status", text(name)),
        (
            "latestValidHash",
            match last_valid {
                Some(hash) => data(&hash),
                None => Json::Null,
            },
        ),
        (
            "validationError",
            match reason {
                Some(reason) => Json::Text(reason),
                None => Json::Null,
            },
        ),
    ])
}

/// What to say of the newest valid block before an invalid one. One from before the merge is no
/// block for the consensus layer, which gets zeros then.
fn valid_before(node: &Node, hash: Hash) -> Hash {
    match node.block(&hash) {
        Some(known) if !known.header.difficulty.is_zero() => [0; 32],
        _ => hash,
    }
}

/// Adds whether a block has the listed transactions, for versions that say so.
fn with_lists(node: &Node, has_lists: bool, status: Json, valid: Option<Hash>) -> Json {
    match status {
        Json::Object(mut members) if has_lists => {
            let value = match valid {
                Some(hash) => Json::Bool(node.has_listed(&hash)),
                None => Json::Null,
            };
            members.push((String::from("inclusionListSatisfied"), value));
            Json::Object(members)
        }
        status => status,
    }
}

/// The start of a hash, for the log.
fn short(hash: &Hash) -> String {
    to_hex(&hash[..4])
}

fn new_payload(
    node: &mut Node,
    version: u64,
    parameters: &[Json],
    ahead: Option<Ahead>,
    needs_witness: bool,
    news: &mut Vec<String>,
) -> Answer {
    let (status, valid) = take_payload(node, version, parameters, ahead, news)?;
    let mut answer = with_lists(node, version >= 6, status, valid);
    if let (Json::Object(members), Some(hash), true) = (&mut answer, valid, needs_witness) {
        let witness = encoded_witness(node, &hash)?;
        members.push((String::from("witness"), data(&witness)));
    }
    Ok(answer)
}

/// The same without what newer versions add. Also returns the hash of a valid block.
fn take_payload(
    node: &mut Node,
    version: u64,
    parameters: &[Json],
    ahead: Option<Ahead>,
    news: &mut Vec<String>,
) -> Result<(Json, Option<Hash>), Failure> {
    let start = Instant::now();
    let payload = match read_payload(&node.config, version, parameters, ahead) {
        Ok(payload) => payload,
        Err(error) if error.code().is_none() => {
            news.push(format!("a payload is invalid: {error:?}"));
            let reason = Some(format!("{error:?}"));
            return Ok((status("INVALID", None, reason), None));
        }
        Err(error) => return Err(error.into()),
    };
    let (number, hash) = (payload.number, payload.hash);
    if let Some(problem) = payload.broken_part() {
        let hash = to_hex(&hash);
        news.push(format!("block {number} {hash} is invalid: {problem}"));
        return Ok((status("INVALID", None, Some(String::from(problem))), None));
    }
    let line = format!("block {number} {}", short(&hash));
    match node.insert(payload) {
        Status::Valid => {
            let gas = match node.block(&hash) {
                Some(known) => known.header.gas_used,
                None => 0,
            };
            let time = start.elapsed().as_millis();
            news.push(format!("{line} is valid, with {gas} gas, in {time} ms"));
            Ok((status("VALID", Some(hash), None), Some(hash)))
        }
        Status::Waiting => {
            news.push(format!("{line} waits for those before it"));
            Ok((status("SYNCING", None, None), None))
        }
        Status::Invalid { last_valid, reason } => {
            // Whoever looks into this needs the whole hash.
            let hash = to_hex(&hash);
            news.push(format!("block {number} {hash} is invalid: {reason}"));
            let last_valid = valid_before(node, last_valid);
            Ok((status("INVALID", Some(last_valid), Some(reason)), None))
        }
        Status::Failed(problem) => Err(broken(problem)),
    }
}

fn forkchoice(
    node: &mut Node,
    version: u64,
    parameters: &[Json],
    news: &mut Vec<String>,
) -> Answer {
    let choice = read_forkchoice(parameter(parameters, 0, "the forkchoice")?)?;
    if let (Some(columns), true) = (parameters.get(2), version >= 4) {
        // This node always wants all of them.
        if *columns != Json::Null {
            to_columns(columns)?;
        }
    }
    let before = node.head;
    let taken = node.choose(&choice);
    let chosen = match taken {
        Choice::Taken | Choice::Old => status("VALID", Some(choice.head), None),
        Choice::Unknown => {
            let head = short(&choice.head);
            news.push(format!("the head {head} isn't known yet"));
            status("SYNCING", None, None)
        }
        Choice::Invalid(last_valid) => {
            let last_valid = last_valid.map(|hash| valid_before(node, hash));
            status("INVALID", last_valid, None)
        }
        Choice::Refused => return Err(fail(-38002, "invalid forkchoice state")),
    };
    let valid = match taken {
        Choice::Taken | Choice::Old => Some(choice.head),
        _ => None,
    };
    let chosen = with_lists(node, version >= 5, chosen, valid);
    let mut id = Json::Null;
    if taken == Choice::Taken {
        if node.head != before {
            let number = node.head_header().number;
            news.push(format!("block {number} {} is the head", short(&node.head)));
        }
        match parameters.get(1) {
            None | Some(Json::Null) => (),
            Some(value) => {
                let wanted = read_attributes(&node.config, version, value, node.head_header())?;
                id = data(&node.ask(version, wanted));
            }
        }
    }
    Ok(object(vec![("payloadStatus", chosen), ("payloadId", id)]))
}

fn get_payload(
    node: &mut Node,
    version: u64,
    parameters: &[Json],
    news: &mut Vec<String>,
) -> Answer {
    let id = parameter(parameters, 0, "the payload's id")?;
    let id = id.bytes().ok_or(wrong("the payload's id"))?;
    match node.build(&id) {
        Ok(Some((built, blobs))) if gives(version, built.fork) => {
            news.push(format!(
                "made block {} {} with {} transactions",
                built.header.number,
                short(&built.header.hash),
                built.transactions.len()
            ));
            Ok(show::payload(version, built, blobs))
        }
        Ok(Some(_)) => Err(PayloadError::UnsupportedFork.into()),
        Ok(None) => Err(fail(-38001, "unknown payload")),
        Err(problem) => Err(broken(problem)),
    }
}

/// Finds blobs of transactions by their hashes. Version 1 is for the proofs from
/// before Osaka, and the others for those since then. If one is missing, version 2
/// gives none.
fn get_blobs(node: &Node, version: u64, parameters: &[Json]) -> Answer {
    if version == 1 && node.has_cells() {
        return Err(PayloadError::UnsupportedFork.into());
    }
    let items = parameter(parameters, 0, "the hashes")?.items();
    if items.len() > MOST_BLOBS {
        return Err(fail(-38004, "too many blobs"));
    }
    let mut hashes = Vec::with_capacity(items.len());
    for item in items {
        hashes.push(to_hash(item)?);
    }
    let columns = if version >= 4 {
        to_columns(parameter(parameters, 1, "the columns")?)?
    } else {
        Vec::new()
    };
    if version >= 2 && (node.is_behind || !node.has_cells()) {
        return Ok(Json::Null);
    }
    let mut out = Vec::with_capacity(hashes.len());
    for hash in &hashes {
        match node.blob(hash) {
            Some((blobs, index)) => out.push(show::blob(version, blobs, index, &columns)),
            None if version == 2 => return Ok(Json::Null),
            None => out.push(Json::Null),
        }
    }
    Ok(Json::List(out))
}

/// The columns whose bits are set, where the first one is the lowest bit of the
/// first byte.
fn to_columns(value: &Json) -> Result<Vec<usize>, Failure> {
    let bits = value.bytes().ok_or(wrong("the columns"))?;
    if 8 * bits.len() != CELLS {
        return Err(wrong("the columns"));
    }
    let mut out = Vec::new();
    let mut column = 0;
    while column < CELLS {
        if (bits[column / 8] >> (column % 8)) & 1 == 1 {
            out.push(column);
        }
        column += 1;
    }
    Ok(out)
}

fn body(node: &mut Node, version: u64, hash: &Hash) -> Answer {
    match node.body(hash).map_err(broken)? {
        Some(stored) => match decode_block(&stored.block) {
            Ok(body) => Ok(show::body(version, &body, &stored.access_list)),
            Err(_) => Err(broken(String::from("a block on disk is damaged"))),
        },
        None => Ok(Json::Null),
    }
}
