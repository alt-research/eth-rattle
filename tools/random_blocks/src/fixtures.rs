//! Writes random blocks as official tests have them, with what this client says of each, for
//! the test programs of other clients, such as `evm blocktest` of Geth, and for the specs.

use std::fmt::Write as _;

use chain::{Header, Transaction, execute_block};

use crate::conflicts::Case;
use evm::Fork;
use json::to_hex;
use u256::U256;

use crate::conflicts::{Network, Round};
use crate::dice::Dice;

/// What the tests call the forks.
const NAMES: [(&str, &str); 9] = [
    ("step", "BPO2ToAmsterdamAtTime15k"),
    ("paris", "Paris"),
    ("shanghai", "Shanghai"),
    ("cancun", "Cancun"),
    ("prague", "Prague"),
    ("osaka", "BPO2"),
    ("amsterdam", "Amsterdam"),
    ("bogota", "Bogota"),
    ("bogota1", "Bogota"),
];

fn quantity(value: &U256) -> String {
    let digits = to_hex(&value.to_be_bytes());
    let digits = digits[2..].trim_start_matches('0');
    format!("0x{}", if digits.is_empty() { "0" } else { digits })
}

fn header(header: &Header, fork: Fork) -> String {
    let mut out = String::from("{");
    let mut put = |name: &str, value: String| {
        let comma = if out.len() > 1 { "," } else { "" };
        write!(out, "{comma}\"{name}\":\"{value}\"").expect("a text takes all");
    };
    let number = |value: u64| format!("{value:#x}");
    put("parentHash", to_hex(&header.parent_hash));
    put("uncleHash", to_hex(&header.ommers_hash));
    put("coinbase", to_hex(&header.coinbase));
    put("stateRoot", to_hex(&header.state_root));
    put("transactionsTrie", to_hex(&header.transactions_root));
    put("receiptTrie", to_hex(&header.receipts_root));
    put("bloom", to_hex(&header.logs_bloom));
    put("difficulty", quantity(&header.difficulty));
    put("number", number(header.number));
    put("gasLimit", number(header.gas_limit));
    put("gasUsed", number(header.gas_used));
    put("timestamp", number(header.timestamp));
    put("extraData", to_hex(&header.extra_data));
    put("mixHash", to_hex(&header.prev_randao));
    put("nonce", to_hex(&header.nonce));
    put("baseFeePerGas", quantity(&header.base_fee));
    if fork >= Fork::Shanghai {
        put("withdrawalsRoot", to_hex(&header.withdrawals_root));
    }
    if fork >= Fork::Cancun {
        put("blobGasUsed", number(header.blob_gas_used));
        put("excessBlobGas", number(header.excess_blob_gas));
        put("parentBeaconBlockRoot", to_hex(&header.parent_beacon_root));
    }
    if fork >= Fork::Prague {
        put("requestsHash", to_hex(&header.requests_hash));
    }
    if fork >= Fork::Amsterdam {
        put("blockAccessListHash", to_hex(&header.access_list_hash));
        put("slotNumber", number(header.slot_number));
    }
    put("hash", to_hex(&header.hash));
    out.push('}');
    out
}

fn accounts(network: &Network) -> String {
    let mut all = Vec::new();
    for one in &network.accounts {
        let mut slots = Vec::new();
        for (key, value) in &one.storage {
            let (key, value) = (key.to_be_bytes(), value.to_be_bytes());
            slots.push(format!("\"{}\":\"{}\"", to_hex(&key), to_hex(&value)));
        }
        all.push(format!(
            "\"{}\":{{\"nonce\":\"{:#x}\",\"balance\":\"{}\",\"code\":\"{}\",\"storage\":{{{}}}}}",
            to_hex(&one.address),
            one.nonce,
            quantity(&one.balance),
            to_hex(&one.code),
            slots.join(",")
        ));
    }
    all.join(",")
}

/// What `engine_newPayloadV5` takes of a block, and the number of the method.
fn payload(case: &Case, fork: Fork) -> String {
    let header = &case.header;
    let hash = hashes::keccak256(&header.encode(fork));
    let number = |value: u64| format!("{value:#x}");
    let texts = |all: &[Vec<u8>]| {
        let all: Vec<String> = all
            .iter()
            .map(|one| format!("\"{}\"", to_hex(one)))
            .collect();
        format!("[{}]", all.join(","))
    };
    let mut withdrawals = Vec::new();
    for raw in &case.withdrawals {
        let mut one = rlp::Reader::of_list(raw).expect("its own withdrawal");
        let (index, validator) = (one.u64().expect("a number"), one.u64().expect("a number"));
        let to = to_hex(&one.address().expect("an address"));
        let amount = one.u64().expect("a number");
        withdrawals.push(format!(
            "{{\"index\":\"{index:#x}\",\"validatorIndex\":\"{validator:#x}\",\"address\":\"{to}\",\"amount\":\"{amount:#x}\"}}"
        ));
    }
    let mut blobs = Vec::new();
    for raw in &case.transactions {
        if let Ok(read) = Transaction::decode(raw, fork) {
            blobs.extend(read.blob_hashes.iter().map(|hash| hash.to_vec()));
        }
    }
    let mut out = String::from("{");
    for (name, value) in [
        ("parentHash", to_hex(&header.parent_hash)),
        ("feeRecipient", to_hex(&header.coinbase)),
        ("stateRoot", to_hex(&header.state_root)),
        ("receiptsRoot", to_hex(&header.receipts_root)),
        ("logsBloom", to_hex(&header.logs_bloom)),
        ("prevRandao", to_hex(&header.prev_randao)),
        ("blockNumber", number(header.number)),
        ("gasLimit", number(header.gas_limit)),
        ("gasUsed", number(header.gas_used)),
        ("timestamp", number(header.timestamp)),
        ("extraData", to_hex(&header.extra_data)),
        ("baseFeePerGas", quantity(&header.base_fee)),
        ("blockHash", to_hex(&hash)),
        ("blobGasUsed", number(header.blob_gas_used)),
        ("excessBlobGas", number(header.excess_blob_gas)),
        ("blockAccessList", to_hex(&case.list)),
        ("slotNumber", number(header.slot_number)),
    ] {
        write!(out, "\"{name}\":\"{value}\",").expect("a text takes all");
    }
    let (transactions, all) = (texts(&case.transactions), withdrawals.join(","));
    write!(
        out,
        "\"transactions\":{transactions},\"withdrawals\":[{all}]}}"
    )
    .expect("a text takes all");
    format!(
        "{{\"params\":[{out},{},\"{}\",{}],\"newPayloadVersion\":\"5\",\"forkchoiceUpdatedVersion\":\"4\"",
        texts(&blobs),
        to_hex(&header.parent_beacon_root),
        texts(&case.requests),
    )
}

/// `SEED COUNT FILE [FORK [FIRST]]`. With a FILE that ends with `.payloads.json` they are for the Engine API.
pub fn write(words: &[String]) {
    let number = |i: usize| words[i].parse::<u64>().expect("a number");
    let (seed, count) = (number(0), number(1));
    let start = if words.len() > 4 { number(4) } else { 0 };
    let is_engine = words[2].ends_with(".payloads.json");
    let mut tests = Vec::new();
    let (mut valid, mut all) = (0, 0);
    for index in start..start + count {
        let mut dice = Dice::new(seed * 1_000_003 + index);
        let Some(round) = Round::new(&mut dice, words.get(3).map(String::as_str), true) else {
            continue;
        };
        let (rules, first) = (round.network.rules, &round.head.header);
        let Some((_, name)) = NAMES.iter().find(|(name, _)| *name == round.name) else {
            continue;
        };
        let near = round.network.near();
        let before = round.network.before.fork;
        let mut blocks = vec![(String::from("right"), round.case.encode(&rules))];
        let mut cases = vec![round.case.clone()];
        for _ in 0..6 {
            let mut other = round.case.clone();
            let what = other.spoil(rules.fork, &near, &round.refused, &mut dice);
            blocks.push((what, other.encode(&rules)));
            cases.push(other);
        }
        for _ in 0..if is_engine { 0 } else { 3 } {
            let mut raw = blocks[0].1.clone();
            let place = dice.below(raw.len() as u64) as usize;
            raw[place] ^= 1 << dice.below(8);
            blocks.push((format!("byte {place}"), raw));
        }
        let accounts = accounts(&round.network);
        for (part, (what, raw)) in blocks.iter().enumerate() {
            let found = execute_block(&round.network.config, &round.head, raw);
            all += 1;
            let mut block = format!("{{\"rlp\":\"{}\"", to_hex(raw));
            let last = match &found {
                Ok(head) => {
                    valid += 1;
                    let header = header(&head.header, rules.fork);
                    write!(block, ",\"blockHeader\":{header}").expect("a text takes all");
                    head.header.hash
                }
                Err(error) => {
                    let error = format!("{error:?}").replace('"', "'");
                    write!(block, ",\"expectException\":\"{error}\"").expect("a text takes all");
                    first.hash
                }
            };
            if is_engine {
                // The client hashes the header itself, so what no payload can say makes another hash.
                let wrong = match found.is_ok() {
                    true => String::new(),
                    false => format!(
                        ",\"validationError\":\"{}\"",
                        format!("{:?}", found.as_ref().err()).replace('"', "'")
                    ),
                };
                let entry = payload(&cases[part], rules.fork);
                tests.push(format!(
                    "\"{} {seed} {index} {part}: {what}\":{{\"network\":\"{name}\",\
                     \"genesisBlockHeader\":{},\"pre\":{{{accounts}}},\"lastblockhash\":\"{}\",\
                     \"config\":{{\"network\":\"{name}\",\"chainid\":\"0x01\"}},\
                     \"engineNewPayloads\":[{entry}{wrong}}}]}}",
                    round.name,
                    header(first, before),
                    to_hex(&last),
                ));
                continue;
            }
            tests.push(format!(
                "\"{} {seed} {index} {part}: {what}\":{{\"network\":\"{name}\",\
                 \"genesisBlockHeader\":{},\"pre\":{{{accounts}}},\"lastblockhash\":\"{}\",\
                 \"config\":{{\"network\":\"{name}\",\"chainid\":\"0x01\"}},\
                 \"blocks\":[{block}}}],\"sealEngine\":\"NoProof\"}}",
                round.name,
                header(first, before),
                to_hex(&last),
            ));
        }
    }
    let text = format!("{{\n{}\n}}\n", tests.join(",\n"));
    std::fs::write(&words[2], text).expect("room on the disk");
    println!("{all} blocks, {valid} valid");
}
