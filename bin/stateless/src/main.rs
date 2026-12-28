// Checks single blocks, each with a witness: the part of the state that the block
// needs, as nodes of the tries.
//
//     stateless [--genesis GENESIS] FILE...
//
// They are mainnet's, or those of the network with this genesis file.
//
//     stateless [--genesis GENESIS] --report FILE
//
// Check one native witness, including the encoding of every supplied node,
// and emit one JSON result for tools/witness_regression.py.
//
//     stateless [--genesis GENESIS] --guest FILE
//
// Reads one block with its witness in the form that the execution specs have for programs
// inside of a proof, and prints the answer in that form.
//
// Each file is JSON with the members `block`, as `debug_getRawBlock` gives it,
// and `witness`, as `debug_executionWitness` does. The witness needs no trust,
// since the block names its parent by a hash, and that leads to all the rest.
// Whether the block is in the real chain has to be checked by its own hash.

use chain::{Config, Error, Head, Header, execute_block};
use engine::run_guest;
use evm::{Fork, Unknown};
use hashes::keccak256;
use json::Json;
use trie::TrieError;
use u256::U256;

fn hex(bytes: &[u8]) -> String {
    let mut out = String::from("0x");
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn bytes(object: &Json, name: &str) -> Result<Vec<u8>, String> {
    let value = object.get(name).and_then(Json::bytes);
    value.ok_or(format!("no {name}"))
}

/// A number or a hash. A field that the header's fork doesn't have is zero.
fn number(object: &Json, name: &str) -> Result<U256, String> {
    match object.get(name) {
        None | Some(Json::Null) => return Ok(u256::ZERO),
        Some(_) => {}
    }
    let value = bytes(object, name)?;
    if value.len() > 32 {
        return Err(format!("{name} is too long"));
    }
    Ok(U256::from_be_slice(&value))
}

fn small(object: &Json, name: &str) -> Result<u64, String> {
    let value = number(object, name)?.to_u64();
    value.ok_or(format!("{name} is too large"))
}

fn decode(raw: &[u8], config: &Config) -> Result<Header, String> {
    match Header::decode(raw, config) {
        Ok((header, _)) => Ok(header),
        Err(error) => Err(format!("a header has {error:?}")),
    }
}

/// Reads a header in the form of `eth_getBlockByNumber`, or an encoded one.
fn header(value: &Json, config: &Config) -> Result<Header, String> {
    if let Some(raw) = value.bytes() {
        return decode(&raw, config);
    }
    let hash = |name: &str| number(value, name).map(|found| found.to_be_bytes());
    let mut header = Header {
        hash: [0; 32],
        parent_hash: hash("parentHash")?,
        ommers_hash: hash("sha3Uncles")?,
        coinbase: number(value, "miner")?.to_address(),
        state_root: hash("stateRoot")?,
        transactions_root: hash("transactionsRoot")?,
        receipts_root: hash("receiptsRoot")?,
        logs_bloom: bytes(value, "logsBloom")?,
        difficulty: number(value, "difficulty")?,
        number: small(value, "number")?,
        gas_limit: small(value, "gasLimit")?,
        gas_used: small(value, "gasUsed")?,
        timestamp: small(value, "timestamp")?,
        extra_data: bytes(value, "extraData")?,
        prev_randao: hash("mixHash")?,
        nonce: bytes(value, "nonce")?,
        base_fee: number(value, "baseFeePerGas")?,
        withdrawals_root: hash("withdrawalsRoot")?,
        blob_gas_used: small(value, "blobGasUsed")?,
        excess_blob_gas: small(value, "excessBlobGas")?,
        parent_beacon_root: hash("parentBeaconBlockRoot")?,
        requests_hash: hash("requestsHash")?,
        access_list_hash: [0; 32],
        slot_number: 0,
    };
    let rules = config.rules_of(header.number, header.timestamp, &header.difficulty);
    let rules = rules.ok_or("a header is from an unsupported fork")?;
    if rules.fork >= Fork::Amsterdam {
        header.access_list_hash = hash("blockAccessListHash")?;
        header.slot_number = small(value, "slotNumber")?;
    }
    // The hash doesn't cover what this fork's headers don't have, so that must not stay.
    decode(&header.encode(rules.fork), config)
}

fn list(witness: &Json, name: &str) -> Result<Vec<Vec<u8>>, String> {
    let mut out = Vec::new();
    for item in witness.get(name).ok_or(format!("no {name}"))?.items() {
        out.push(item.bytes().ok_or(format!("{name} isn't hexadecimal"))?);
    }
    Ok(out)
}

/// What is wrong with the witness.
fn missing(unknown: Unknown) -> String {
    match unknown {
        Unknown::Trie(TrieError::Missing(hash)) => format!("it lacks {}", hex(&hash)),
        Unknown::Trie(TrieError::Node) => "it has a bad node".to_string(),
        Unknown::Trie(TrieError::Disk) => "the disk failed".to_string(),
        Unknown::BlockHash(number) => format!("it lacks the header of block {number}"),
    }
}

fn read_json(path: &str) -> Result<Json, String> {
    let text = std::fs::read(path).map_err(|error| error.to_string())?;
    json::parse(&text).map_err(|error| format!("not valid JSON at byte {}", error.0))
}

struct Checked {
    head: Head,
    parent_root: [u8; 32],
    root_index: Option<usize>,
}

struct Failure {
    status: &'static str,
    message: String,
}

impl From<String> for Failure {
    fn from(message: String) -> Self {
        Self {
            status: "malformed",
            message,
        }
    }
}

fn check(config: &Config, path: &str, report: bool) -> Result<Checked, Failure> {
    let file = read_json(path)?;
    let witness = file
        .get("witness")
        .ok_or_else(|| String::from("no witness"))?;
    if report {
        for part in ["headers", "codes", "state"] {
            if !matches!(witness.get(part), Some(Json::List(_))) {
                return Err(Failure::from(format!("{part} must be an array")));
            }
        }
    }
    let mut headers = Vec::new();
    for value in witness
        .get("headers")
        .ok_or_else(|| String::from("no headers"))?
        .items()
    {
        headers.push(header(value, config)?);
    }
    let codes = list(witness, "codes")?;
    let nodes = list(witness, "state")?;
    let mut root_index = None;
    if report {
        // A node on disk can carry position hints. No part of a hint may
        // appear in a witness, even on a node this execution won't read.
        if let Some(parent) = headers.last() {
            for (i, raw) in nodes.iter().enumerate() {
                if !trie::is_node(raw) {
                    return Err(Failure::from(format!(
                        "state[{i}] is not one complete trie node"
                    )));
                }
                if root_index.is_none() && keccak256(raw) == parent.state_root {
                    root_index = Some(i);
                }
            }
        }
    }
    let parent = Head::from_witness(headers, nodes, codes)
        .ok_or_else(|| String::from("the witness has no unbroken chain of headers"))?;
    match execute_block(config, &parent, &bytes(&file, "block")?) {
        Ok(head) => Ok(Checked {
            head,
            parent_root: parent.header.state_root,
            root_index,
        }),
        Err(Error::Unknown(unknown)) => Err(Failure {
            status: "unknown",
            message: format!("can't be checked: {}", missing(unknown)),
        }),
        // Nothing vouches for the witness, so that says nothing about the block.
        Err(Error::ParentHash) => Err(Failure {
            status: "wrong_parent",
            message: String::from("can't be checked: the witness is for another parent"),
        }),
        Err(error) => Err(Failure {
            status: "invalid",
            message: format!("isn't valid: {error:?}"),
        }),
    }
}

fn report(result: &Result<Checked, Failure>, chain: u64, genesis: Option<[u8; 32]>) -> String {
    let number = |n: u64| Json::Number(n.to_string());
    let hash = |value: &[u8]| Json::Text(hex(value));
    let fields = match result {
        Ok(checked) => {
            let h = &checked.head.header;
            vec![
                ("status", Json::Text(String::from("valid"))),
                ("chainId", number(chain)),
                ("genesis", genesis.as_ref().map_or(Json::Null, |g| hash(g))),
                ("number", number(h.number)),
                ("hash", hash(&h.hash)),
                ("parentHash", hash(&h.parent_hash)),
                ("stateRoot", hash(&h.state_root)),
                ("receiptsRoot", hash(&h.receipts_root)),
                ("gasUsed", number(h.gas_used)),
                ("parentStateRoot", hash(&checked.parent_root)),
                (
                    "parentNode",
                    checked.root_index.map_or(Json::Null, |i| number(i as u64)),
                ),
            ]
        }
        Err(error) => vec![
            ("status", Json::Text(String::from(error.status))),
            ("message", Json::Text(error.message.clone())),
        ],
    };
    let mut members = Vec::new();
    for (name, value) in fields {
        members.push((String::from(name), value));
    }
    json::write(&Json::Object(members))
}

fn main() {
    let arguments: Vec<String> = std::env::args().collect();
    let (mut genesis, mut files) = (None, &arguments[1..]);
    if files.len() > 2 && files[0] == "--genesis" {
        genesis = Some(&files[1]);
        files = &files[2..];
    }
    let is_guest = files.len() == 2 && files[0] == "--guest";
    let is_report = files.len() == 2 && files[0] == "--report";
    if files.is_empty() || (files[0].starts_with("--") && !is_guest && !is_report) {
        eprintln!("usage: stateless [--genesis GENESIS] FILE... or --guest FILE or --report FILE");
        std::process::exit(2);
    }
    let (config, genesis_hash) = match genesis {
        None => (Config::mainnet(), None),
        Some(path) => match read_json(path).and_then(|file| genesis::read(&file)) {
            Ok((config, first)) => (config, Some(first.header.hash)),
            Err(error) => {
                eprintln!("{path}: {error}");
                std::process::exit(2);
            }
        },
    };
    if is_report {
        let result = check(&config, &files[1], true);
        println!("{}", report(&result, config.chain_id, genesis_hash));
        if result.is_err() {
            std::process::exit(1);
        }
        return;
    }
    if is_guest {
        match std::fs::read(&files[1]) {
            Ok(message) => {
                let config_of = |id| (id == config.chain_id).then(|| config.clone());
                println!("{}", hex(&run_guest(config_of, &message)));
            }
            Err(error) => {
                eprintln!("{}: {error}", files[1]);
                std::process::exit(2);
            }
        }
        return;
    }
    let mut failed = false;
    for path in files {
        match check(&config, path, false) {
            Ok(Checked { head, .. }) => println!(
                "{} {} is valid, with {} gas",
                head.header.number,
                hex(&head.header.hash),
                head.header.gas_used
            ),
            Err(error) => {
                println!("{path}: {}", error.message);
                failed = true;
            }
        }
    }
    if failed {
        std::process::exit(1);
    }
}
