// Checks single blocks, each with a witness: the part of the state that the block
// needs, as nodes of the tries.
//
//     stateless [--genesis GENESIS] FILE...
//
// They are mainnet's, or those of the network with this genesis file.
//
// Each file is JSON with the members `block`, as `debug_getRawBlock` gives it,
// and `witness`, as `debug_executionWitness` does. The witness needs no trust,
// since the block names its parent by a hash, and that leads to all the rest.
// Whether the block is in the real chain has to be checked by its own hash.

use chain::{Config, Error, Head, Header, execute_block};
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

/// Reads a header in the form of `eth_getBlockByNumber`, or an encoded one.
fn header(value: &Json, config: &Config) -> Result<Header, String> {
    if let Some(raw) = value.bytes() {
        return match Header::decode(&raw, config) {
            Ok((header, _)) => Ok(header),
            Err(error) => Err(format!("a header has {error:?}")),
        };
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
    header.hash = keccak256(&header.encode(rules.fork));
    Ok(header)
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

fn check(config: &Config, path: &str) -> Result<Head, String> {
    let file = read_json(path)?;
    let witness = file.get("witness").ok_or("no witness")?;
    let mut headers = Vec::new();
    for value in witness.get("headers").ok_or("no headers")?.items() {
        headers.push(header(value, config)?);
    }
    let codes = list(witness, "codes")?;
    let nodes = list(witness, "state")?;
    let parent = Head::from_witness(headers, nodes, codes)
        .ok_or("the witness has no unbroken chain of headers")?;
    match execute_block(config, &parent, &bytes(&file, "block")?) {
        Ok(head) => Ok(head),
        Err(Error::Unknown(unknown)) => Err(format!("can't be checked: {}", missing(unknown))),
        Err(error) => Err(format!("isn't valid: {error:?}")),
    }
}

fn main() {
    let arguments: Vec<String> = std::env::args().collect();
    let (genesis, files) = if arguments.len() > 3 && arguments[1] == "--genesis" {
        (Some(&arguments[2]), &arguments[3..])
    } else if arguments.len() > 1 && !arguments[1].starts_with("--") {
        (None, &arguments[1..])
    } else {
        eprintln!("usage: stateless [--genesis GENESIS] FILE...");
        std::process::exit(2);
    };
    let config = match genesis {
        None => Config::mainnet(),
        Some(path) => match read_json(path).and_then(|file| genesis::read(&file)) {
            Ok((config, _)) => config,
            Err(error) => {
                eprintln!("{path}: {error}");
                std::process::exit(2);
            }
        },
    };
    let mut failed = false;
    for path in files {
        match check(&config, path) {
            Ok(head) => println!(
                "{} {} is valid, with {} gas",
                head.header.number,
                hex(&head.header.hash),
                head.header.gas_used
            ),
            Err(error) => {
                println!("{path}: {error}");
                failed = true;
            }
        }
    }
    if failed {
        std::process::exit(1);
    }
}
