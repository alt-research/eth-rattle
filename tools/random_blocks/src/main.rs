//! Makes a first state with accounts of all kinds, and blocks of random transactions on top
//! of it, for other clients to judge:
//!
//!     random_blocks SEED SCENES BLOCKS GENESIS.json FOLDER [without-signed-frames | ways]
//!
//! The genesis file has to be for a network with Bogota. In the folder there are then
//! `genesis.json`, with more accounts in it, and `blocks.jsonl`. Each of its lines has one
//! block that could be the first, and the transactions that had no place in it. With `ways`,
//! each block is also run in the ways below.
//!
//!     random_blocks --ways SEED BLOCKS [FORK [FIRST]]
//!
//! Runs other random blocks in each way that this client has, and compares.
//!
//!     random_blocks --chains SEED CHAINS [FORK [FIRST]]
//!
//! The same for chains of up to eight of them, on one state that also goes back and to the disk.
//!
//!     random_blocks --tests SEED BLOCKS FILE [FORK [FIRST]]
//!
//! Writes such blocks as official tests, with what this client says of them.
//! If FILE ends with `.payloads.json`, they are payloads of Amsterdam for the Engine API.
//!
//!     random_blocks --hostile SEED BLOCKS [FORK [FIRST]]
//!
//! Changes such blocks, their access lists, the states before them and messages for the guest.
//!
//! FORK is a name such as `osaka`, or `step` for a first block of Amsterdam after one of BPO2.

mod accounts;
mod chains;
mod code;
mod conflicts;
mod dice;
mod fixtures;
mod hostile;
mod transactions;
mod ways;

use std::fmt::Write as _;
use std::fs;
use std::io::{BufWriter, Write};

use chain::{Attributes, Built, Choosing, Rules, Transaction, encode_block, execute_block};
use evm::{Address, Fork};
use json::{Json, to_hex};
use u256::U256;

use accounts::{ASKING, NEAR, Scene, TRUSTING};
use code::Start;
use conflicts::Case;
use dice::Dice;
use transactions::Sender;
use ways::{Counts, Same};

/// EIP-8141's example with a signature of each kind.
const EXAMPLE: &str = include_str!("../../../crates/chain/tests/both-signatures.txt");

/// What all accounts have at first: enough to pay any fee.
const BALANCE: &str = "0x1000000000000000000000000";

fn put_account(out: &mut String, address: &[u8], nonce: u64, balance: &str, start: &Start) {
    let mut slots = Vec::new();
    for (slot, value) in &start.storage {
        slots.push(format!("\"{}\":\"{}\"", to_hex(slot), to_hex(value)));
    }
    write!(
        out,
        "\"{}\":{{\"nonce\":\"{nonce:#x}\",\"balance\":\"{balance}\",\"code\":\"{}\",\"storage\":{{{}}}}},",
        to_hex(address),
        to_hex(&start.code),
        slots.join(","),
    )
    .expect("a text takes all");
}

fn quantity(value: &U256) -> String {
    let digits = to_hex(&value.to_be_bytes());
    let digits = digits[2..].trim_start_matches('0');
    format!("0x{}", if digits.is_empty() { "0" } else { digits })
}

fn list(items: &[Vec<u8>]) -> Json {
    Json::List(items.iter().map(|item| Json::Text(to_hex(item))).collect())
}

/// What `engine_newPayload` takes, and the transactions that aren't in there.
fn line(built: &Built, candidates: &[Vec<u8>]) -> Json {
    let header = &built.header;
    let data = |bytes: &[u8]| Json::Text(to_hex(bytes));
    let number = |value: u64| Json::Text(format!("{value:#x}"));
    let object = |members: Vec<(&str, Json)>| {
        Json::Object(
            members
                .into_iter()
                .map(|(name, value)| (name.into(), value))
                .collect(),
        )
    };
    let payload = object(vec![
        ("parentHash", data(&header.parent_hash)),
        ("feeRecipient", data(&header.coinbase)),
        ("stateRoot", data(&header.state_root)),
        ("receiptsRoot", data(&header.receipts_root)),
        ("logsBloom", data(&header.logs_bloom)),
        ("prevRandao", data(&header.prev_randao)),
        ("blockNumber", number(header.number)),
        ("gasLimit", number(header.gas_limit)),
        ("gasUsed", number(header.gas_used)),
        ("timestamp", number(header.timestamp)),
        ("extraData", data(&header.extra_data)),
        ("baseFeePerGas", Json::Text(quantity(&header.base_fee))),
        ("blockHash", data(&header.hash)),
        ("transactions", list(&built.transactions)),
        ("withdrawals", Json::List(Vec::new())),
        ("blobGasUsed", number(header.blob_gas_used)),
        ("excessBlobGas", number(header.excess_blob_gas)),
        ("blockAccessList", data(&built.access_list)),
        ("slotNumber", number(header.slot_number)),
    ]);
    let mut refused = Vec::new();
    for raw in candidates {
        if !built.transactions.contains(raw) {
            refused.push(raw.clone());
        }
    }
    object(vec![
        ("payload", payload),
        ("beaconRoot", data(&header.parent_beacon_root)),
        ("requests", list(&built.requests)),
        ("refused", list(&refused)),
    ])
}

fn main() {
    let words: Vec<String> = std::env::args().collect();
    if words.len() >= 4 && words[1] == "--ways" {
        return ways::run(&words[2..]);
    }
    if words.len() >= 4 && words[1] == "--chains" {
        return chains::run(&words[2..]);
    }
    if words.len() >= 4 && words[1] == "--hostile" {
        return hostile::run(&words[2..]);
    }
    if words.len() >= 5 && words[1] == "--tests" {
        return fixtures::write(&words[2..]);
    }
    if words.len() < 6 {
        eprintln!(
            "random_blocks SEED SCENES BLOCKS GENESIS.json FOLDER [without-signed-frames | ways]"
        );
        std::process::exit(2);
    }
    let number = |i: usize| words[i].parse::<u64>().expect("a number");
    let mut dice = Dice::new(number(1));
    let folder = &words[5];

    let mut more = String::new();
    let trusting = Start {
        code: vec![0],
        ..Start::default()
    };
    put_account(&mut more, &TRUSTING, 1, "0x0", &trusting);
    let asking = Start {
        code: code::asking(),
        ..Start::default()
    };
    put_account(&mut more, &ASKING, 1, "0x0", &asking);
    let mut scenes = Vec::new();
    for index in 0..number(2) {
        let scene = Scene::new(index);
        let starts: Vec<Start> = (0..NEAR)
            .map(|i| code::start(&mut dice, &scene, i))
            .collect();
        for (account, start) in scene.near.iter().zip(&starts) {
            put_account(&mut more, &account.address, dice.below(2), BALANCE, start);
        }
        scenes.push((scene, starts));
    }
    let text = fs::read_to_string(&words[4]).expect("the genesis file");
    let place = text.find("\"alloc\"").expect("accounts in the file");
    let place = place + text[place..].find('{').expect("an object") + 1;
    let text = format!("{}{more}{}", &text[..place], &text[place..]);
    fs::create_dir_all(folder).expect("the folder");
    fs::write(format!("{folder}/genesis.json"), &text).expect("genesis.json");

    let file = json::parse(text.as_bytes()).expect("a genesis file");
    let (config, mut head) = genesis::read(&file).expect("a genesis file");
    let example = Transaction::decode(&accounts::hex(EXAMPLE.trim()), Fork::Bogota1);
    let example = example.expect("the example").frames.expect("its frames");
    let examples = [
        example.frames[0].data.clone(),
        example.frames[1].data.clone(),
    ];
    let out = fs::File::create(format!("{folder}/blocks.jsonl")).expect("blocks.jsonl");
    let mut out = BufWriter::new(out);
    let (mut candidates, mut with_frames, mut others) = (0, 0, 0);
    let (mut frames, mut requests) = (0, 0);
    let checks_ways = words.get(6).is_some_and(|word| word == "ways");
    let mut counts = Counts::default();
    for index in 0..number(3) {
        let (scene, starts) = &scenes[dice.below(scenes.len() as u64) as usize];
        let mut sender = Sender {
            scene,
            starts,
            chain_id: config.chain_id,
            nonces: std::array::from_fn(|i| head.state.nonce(&scene.near[i].address)),
            examples: &examples,
            signs_frames: words.get(6).is_none_or(|word| word == "ways"),
        };
        let count = 1 + dice.below(12);
        let all: Vec<_> = (0..count).map(|_| sender.transaction(&mut dice)).collect();
        let wanted = Attributes {
            timestamp: head.header.timestamp + 36,
            prev_randao: [3; 32],
            coinbase: scene.some_address(&mut dice),
            withdrawals: Vec::new(),
            parent_beacon_root: [4; 32],
            slot_number: 3,
            gas_limit: head.header.gas_limit,
            listed: Vec::new(),
        };
        let mut choosing = Choosing::most(head.header.gas_limit);
        choosing.extra_data = index.to_be_bytes().to_vec();
        let built = head
            .build(&config, &wanted, &all, choosing)
            .expect("a block");
        assert_eq!(built.fork, Fork::Bogota1, "the file is for another network");
        let header = built.header.encode(built.fork);
        let block = encode_block(&header, &built.transactions, Some(&built.withdrawals));
        execute_block(&config, &head, &block).expect("a block that this client takes itself");
        if checks_ways {
            let case = Case {
                header: built.header.clone(),
                transactions: built.transactions.clone(),
                withdrawals: built.withdrawals.clone(),
                requests: built.requests.clone(),
                list: built.access_list.clone(),
            };
            let near: Vec<Address> = scene.near.iter().map(|one| one.address).collect();
            let mut same = Same {
                config: &config,
                rules: &Rules::BOGOTA1,
                head: &head,
                stored: &mut None,
                counts: &mut counts,
            };
            same.check(&case, &near, &all, &mut dice, &format!("block {index}"));
        }
        candidates += all.len();
        requests += built.requests.len();
        for raw in &built.transactions {
            match Transaction::decode(raw, built.fork)
                .expect("its own transaction")
                .frames
            {
                Some(found) => {
                    with_frames += 1;
                    frames += found.frames.len();
                }
                None => others += 1,
            }
        }
        writeln!(out, "{}", json::write(&line(&built, &all))).expect("blocks.jsonl");
    }
    println!(
        "{} blocks from {candidates} transactions: {with_frames} with {frames} frames, \
         {others} others, {requests} lists of requests",
        words[3],
    );
    if checks_ways {
        counts.show();
    }
}
