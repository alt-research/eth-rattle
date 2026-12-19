// The methods of JSON-RPC.

use std::time::Instant;

use chain::decode_block;
use engine::{PayloadError, gives, read_attributes, read_forkchoice, read_payload};
use evm::{Fork, Hash};
use json::{Json, to_hex};
use u256::U256;

use crate::node::{Choice, Node, Status};
use crate::show;
use crate::show::{data, object, quantity, text, wide};

/// The methods for the consensus layer. It asks for them by name before it uses
/// them.
const ENGINE_METHODS: [&str; 23] = [
    "engine_exchangeCapabilities",
    "engine_exchangeTransitionConfigurationV1",
    "engine_getClientVersionV1",
    "engine_newPayloadV1",
    "engine_newPayloadV2",
    "engine_newPayloadV3",
    "engine_newPayloadV4",
    "engine_newPayloadV5",
    "engine_forkchoiceUpdatedV1",
    "engine_forkchoiceUpdatedV2",
    "engine_forkchoiceUpdatedV3",
    "engine_forkchoiceUpdatedV4",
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
];

const NAME: &str = "eth-rattle";
const VERSION: &str = "0.1.0";

const MOST_BODIES: u64 = 1024;
const MOST_IN_BATCH: usize = 100;

/// An error of JSON-RPC.
#[derive(Debug)]
struct Failure {
    code: i64,
    message: String,
}

type Answer = Result<Json, Failure>;

fn fail(code: i64, message: &str) -> Failure {
    Failure {
        code,
        message: String::from(message),
    }
}

fn wrong(name: &str) -> Failure {
    fail(-32602, &format!("invalid parameters: {name}"))
}

impl From<PayloadError> for Failure {
    fn from(error: PayloadError) -> Failure {
        let code = error.code().unwrap_or(-32602);
        fail(code, &format!("{error:?}"))
    }
}

/// The node itself has a problem.
fn broken(message: String) -> Failure {
    Failure {
        code: -32000,
        message,
    }
}

/// Answers a parsed request, or a list of them. Only who is trusted can use the
/// methods for the consensus layer. What is worth a line in the log goes to
/// `news`.
pub fn respond(node: &mut Node, request: &Json, is_trusted: bool, news: &mut Vec<String>) -> Json {
    match request {
        Json::List(requests) if !requests.is_empty() && requests.len() <= MOST_IN_BATCH => {
            let mut out = Vec::with_capacity(requests.len());
            for request in requests {
                out.push(respond_to_one(node, request, is_trusted, news));
            }
            Json::List(out)
        }
        _ => respond_to_one(node, request, is_trusted, news),
    }
}

fn respond_to_one(
    node: &mut Node,
    request: &Json,
    is_trusted: bool,
    news: &mut Vec<String>,
) -> Json {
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
    let answer = if method.is_empty() {
        Err(fail(-32600, "not a request"))
    } else if method.starts_with("engine_") {
        if is_trusted {
            for_consensus(node, method, parameters, news)
        } else {
            Err(fail(-32601, "this method is only on the other port"))
        }
    } else {
        for_users(node, method, parameters)
    };
    let last = match answer {
        Ok(result) => ("result", result),
        Err(failure) => {
            if method.starts_with("engine_") {
                news.push(format!("{method}: {}", failure.message));
            }
            let error = object(vec![
                ("code", Json::Number(format!("{}", failure.code))),
                ("message", Json::Text(failure.message)),
            ]);
            ("error", error)
        }
    };
    object(vec![("jsonrpc", text("2.0")), ("id", id), last])
}

fn parameter<'a>(parameters: &'a [Json], index: usize, name: &str) -> Result<&'a Json, Failure> {
    if index < parameters.len() {
        Ok(&parameters[index])
    } else {
        Err(wrong(name))
    }
}

fn to_hash(value: &Json) -> Result<Hash, Failure> {
    match value.bytes() {
        Some(bytes) if bytes.len() == 32 => {
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&bytes);
            Ok(hash)
        }
        _ => Err(wrong("a hash")),
    }
}

fn to_number(value: &Json) -> Result<u64, Failure> {
    match value.bytes() {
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
    news: &mut Vec<String>,
) -> Answer {
    if !ENGINE_METHODS.contains(&method) {
        return Err(fail(-32601, "this method doesn't exist"));
    }
    let (name, version) = version_of(method);
    match name {
        "engine_newPayload" => new_payload(node, version, parameters, news),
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
        // There is no pool of blobs, so none is ever found.
        "engine_getBlobs" => {
            let count = parameter(parameters, 0, "the hashes")?.items().len();
            Ok(Json::List(vec![Json::Null; count]))
        }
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

/// The start of a hash, for the log.
fn short(hash: &Hash) -> String {
    to_hex(&hash[..4])
}

fn new_payload(
    node: &mut Node,
    version: u64,
    parameters: &[Json],
    news: &mut Vec<String>,
) -> Answer {
    let start = Instant::now();
    let payload = match read_payload(&node.config, version, parameters) {
        Ok(payload) => payload,
        Err(error) if error.code().is_none() => {
            news.push(format!("a payload is invalid: {error:?}"));
            return Ok(status("INVALID", None, Some(format!("{error:?}"))));
        }
        Err(error) => return Err(error.into()),
    };
    let (number, hash) = (payload.number, payload.hash);
    let line = format!("block {number} {}", short(&hash));
    match node.insert(payload) {
        Status::Valid => {
            let gas = match node.block(&hash) {
                Some(known) => known.header.gas_used,
                None => 0,
            };
            let time = start.elapsed().as_millis();
            news.push(format!("{line} is valid, with {gas} gas, in {time} ms"));
            Ok(status("VALID", Some(hash), None))
        }
        Status::Waiting => {
            news.push(format!("{line} waits for those before it"));
            Ok(status("SYNCING", None, None))
        }
        Status::Invalid { last_valid, reason } => {
            news.push(format!("{line} is invalid: {reason}"));
            Ok(status("INVALID", Some(last_valid), Some(reason)))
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
    let before = node.head;
    let taken = node.choose(&choice);
    let chosen = match taken {
        Choice::Taken | Choice::Old => status("VALID", Some(choice.head), None),
        Choice::Unknown => {
            let head = short(&choice.head);
            news.push(format!("the head {head} isn't known yet"));
            status("SYNCING", None, None)
        }
        Choice::Invalid(last_valid) => status("INVALID", last_valid, None),
        Choice::Refused => return Err(fail(-38002, "invalid forkchoice state")),
    };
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
        Ok(Some(built)) if gives(version, built.fork) => {
            news.push(format!(
                "made block {} {} with {} transactions",
                built.header.number,
                short(&built.header.hash),
                built.transactions.len()
            ));
            Ok(show::payload(version, built))
        }
        Ok(Some(_)) => Err(PayloadError::UnsupportedFork.into()),
        Ok(None) => Err(fail(-38001, "unknown payload")),
        Err(problem) => Err(broken(problem)),
    }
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

// For users.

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
                Some(number) => Ok(node.at_number(to_number(number)?)),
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
            let number = to_number(&text(name))?;
            return Ok(node.at_number(number));
        }
    };
    // The consensus layer may not have named the last two yet.
    Ok(node.block(&chosen).map(|_| chosen))
}

fn show_block(node: &mut Node, hash: Option<Hash>, parameters: &[Json]) -> Answer {
    let hash = match hash {
        Some(hash) => hash,
        None => return Ok(Json::Null),
    };
    let stored = node.body(&hash).map_err(broken)?;
    let known = match node.block(&hash) {
        Some(known) => known,
        None => return Ok(Json::Null),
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
    let with_transactions = matches!(parameters.get(1), Some(Json::Bool(true)));
    match decode_block(&block) {
        Ok(body) => Ok(show::block(known, &body, block.len(), with_transactions)),
        Err(_) => Err(broken(String::from("a block on disk is damaged"))),
    }
}

/// Reads something of an account after a block.
fn account(node: &mut Node, method: &str, parameters: &[Json]) -> Answer {
    let address = match parameter(parameters, 0, "the address")?.bytes() {
        Some(bytes) if bytes.len() == 20 => {
            let mut address = [0u8; 20];
            address.copy_from_slice(&bytes);
            address
        }
        _ => return Err(wrong("the address")),
    };
    let is_slot = method == "eth_getStorageAt";
    let mut key = u256::ZERO;
    if is_slot {
        match parameter(parameters, 1, "the slot")?.bytes() {
            Some(bytes) if bytes.len() <= 32 => key = U256::from_be_slice(&bytes),
            _ => return Err(wrong("the slot")),
        }
    }
    let place = if is_slot { 2 } else { 1 };
    let hash = match find_block(node, parameters.get(place))? {
        Some(hash) => hash,
        None => return Err(fail(-32000, "this block isn't known")),
    };
    let state = match node.state(&hash) {
        Some(state) => state,
        None => return Err(fail(-32000, "the state after this block isn't kept")),
    };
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

fn for_users(node: &mut Node, method: &str, parameters: &[Json]) -> Answer {
    match method {
        "web3_clientVersion" => Ok(Json::Text(format!("{NAME}/v{VERSION}"))),
        "net_version" => Ok(Json::Text(format!("{}", node.config.chain_id))),
        // It finds no others, and none can find it.
        "net_listening" => Ok(Json::Bool(false)),
        "net_peerCount" => Ok(quantity(0)),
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
        "eth_getBlockByNumber" => {
            let hash = find_block(node, parameters.first())?;
            show_block(node, hash, parameters)
        }
        "eth_getBlockByHash" => {
            let hash = to_hash(parameter(parameters, 0, "the hash")?)?;
            show_block(node, Some(hash), parameters)
        }
        "eth_getBalance" | "eth_getTransactionCount" | "eth_getCode" | "eth_getStorageAt" => {
            account(node, method, parameters)
        }
        "eth_sendRawTransaction" => {
            let raw = parameter(parameters, 0, "the transaction")?.bytes();
            let raw = raw.ok_or(wrong("the transaction"))?;
            match node.add_transaction(raw) {
                Ok(hash) => Ok(data(&hash)),
                Err(problem) => Err(broken(problem)),
            }
        }
        _ => Err(fail(-32601, "this method doesn't exist")),
    }
}
