// State tests: one transaction, and the state after it.

use chain::{
    Access, Authorization, Error, Rules, Transaction, Usage, execute_transaction, logs_hash,
};
use evm::{Address, Block, Fork, Hash};
use hashes::keccak256;
use json::Json;

use crate::fixture::{address, bytes, hash, number, rules, small, state, to_address, to_number};
use crate::flat::Watched;
use crate::reasons;
use crate::report::{Report, to_hex};

/// The key that nearly all older tests sign with, and its address.
const USUAL_KEY: &str = "0x45a915e4d060149eb4365960e6a7a45f334393093061116b197e3240065ff2d8";
const USUAL_SENDER: &str = "0xa94f5374fce5edbc8e2a8697c15331677e6ebf0b";

/// One of the values that a test lists for the data, the gas or the value.
fn pick<'a>(object: &'a Json, name: &str, index: usize) -> Result<&'a Json, String> {
    let items = object.get(name).ok_or(format!("no {name}"))?.items();
    items.get(index).ok_or(format!("{name} is too short"))
}

fn index(entry: &Json, name: &str) -> usize {
    match entry.get("indexes").and_then(|indexes| indexes.get(name)) {
        Some(Json::Number(text)) => text.parse().unwrap_or(0),
        _ => 0,
    }
}

fn sender(test: &Json) -> Result<Address, String> {
    if test.get("sender").is_some() {
        return address(test, "sender");
    }
    if test.get("secretKey").and_then(Json::text) == Some(USUAL_KEY) {
        return to_address(&json::hex(USUAL_SENDER).unwrap());
    }
    Err("the sender isn't given".to_string())
}

/// Puts a transaction together that the test doesn't give in encoded form.
fn assemble(test: &Json, entry: &Json) -> Result<Transaction, String> {
    let data_index = index(entry, "data");
    let gas = pick(test, "gasLimit", index(entry, "gas"))?;
    let gas = to_number(&gas.bytes().ok_or("a bad gas limit")?)?;
    let value = pick(test, "value", index(entry, "value"))?;
    let data = pick(test, "data", data_index)?;
    let to = bytes(test, "to")?;
    let mut kind = 0;
    let (max_fee, max_priority_fee) = if test.get("maxFeePerGas").is_some() {
        kind = 2;
        (
            number(test, "maxFeePerGas")?,
            number(test, "maxPriorityFeePerGas")?,
        )
    } else {
        (number(test, "gasPrice")?, number(test, "gasPrice")?)
    };

    let mut access_list = Vec::new();
    if let Some(Json::List(lists)) = test.get("accessLists") {
        if kind == 0 {
            kind = 1;
        }
        for item in lists.get(data_index).map(Json::items).unwrap_or(&[]) {
            let mut slots = Vec::new();
            for key in item.get("storageKeys").map(Json::items).unwrap_or(&[]) {
                slots.push(to_number(&key.bytes().ok_or("a bad storage key")?)?);
            }
            access_list.push(Access {
                address: address(item, "address")?,
                slots,
            });
        }
    }
    let mut max_blob_fee = u256::ZERO;
    let mut blob_hashes: Vec<Hash> = Vec::new();
    if test.get("maxFeePerBlobGas").is_some() {
        kind = 3;
        max_blob_fee = number(test, "maxFeePerBlobGas")?;
        let items = test.get("blobVersionedHashes").map(Json::items);
        for item in items.unwrap_or(&[]) {
            let bytes = item.bytes().ok_or("a bad blob hash")?;
            blob_hashes.push(to_number(&bytes)?.to_be_bytes());
        }
    }
    let mut authorizations = Vec::new();
    if let Some(items) = test.get("authorizationList") {
        kind = 4;
        for item in items.items() {
            let parity = if item.get("yParity").is_some() {
                small(item, "yParity")?
            } else {
                small(item, "v")?
            };
            authorizations.push(Authorization::new(
                number(item, "chainId")?,
                address(item, "address")?,
                small(item, "nonce")?,
                parity as u8,
                number(item, "r")?,
                number(item, "s")?,
            ));
        }
    }
    Ok(Transaction {
        kind,
        chain_id: Some(1),
        nonce: small(test, "nonce")?,
        max_priority_fee,
        max_fee,
        gas: gas.to_u64().ok_or("the gas limit is too large")?,
        to: if to.is_empty() {
            None
        } else {
            Some(to_address(&to)?)
        },
        value: to_number(&value.bytes().ok_or("a bad value")?)?,
        data: data.bytes().ok_or("bad data")?,
        access_list,
        max_blob_fee,
        blob_hashes,
        authorizations,
        sender: sender(test)?,
        frames: None,
    })
}

/// The block around the transaction. Earlier blocks have the hashes of their
/// numbers in decimal.
fn block(environment: &Json, rules: &Rules) -> Result<Block, String> {
    let number_of_block = small(environment, "currentNumber")?;
    let mut hashes = Vec::new();
    let mut back = 1;
    while back <= 256 && back <= number_of_block {
        let earlier = number_of_block - back;
        hashes.push((earlier, keccak256(earlier.to_string().as_bytes())));
        back += 1;
    }
    let prev_randao = if rules.fork < Fork::Paris {
        hash(environment, "currentDifficulty")?
    } else if environment.get("currentRandom").is_some() {
        hash(environment, "currentRandom")?
    } else {
        [0; 32]
    };
    let excess = if environment.get("currentExcessBlobGas").is_some() {
        small(environment, "currentExcessBlobGas")?
    } else {
        0
    };
    let slot_number = if environment.get("slotNumber").is_some() {
        small(environment, "slotNumber")?
    } else {
        0
    };
    Ok(Block {
        chain_id: 1,
        number: number_of_block,
        timestamp: small(environment, "currentTimestamp")?,
        coinbase: address(environment, "currentCoinbase")?,
        gas_limit: small(environment, "currentGasLimit")?,
        base_fee: if rules.fork < Fork::London {
            u256::ZERO
        } else {
            number(environment, "currentBaseFee")?
        },
        prev_randao,
        blob_base_fee: rules.blob_base_fee(excess),
        slot_number,
        hashes,
        has_all_hashes: false,
    })
}

fn run_one(test: &Json, rules: &Rules, entry: &Json) -> Result<(), String> {
    let mut state = state(test.get("pre").ok_or("no pre")?)?;
    // So that the transaction finds it in the tries, as in a block.
    state.commit().map_err(|error| format!("{error:?}"))?;
    let flat = Watched::new(&mut state)?;
    let block = block(test.get("env").ok_or("no env")?, rules)?;
    let fields = test.get("transaction").ok_or("no transaction")?;
    let decoded = if entry.get("txbytes").is_some() {
        Transaction::decode(&bytes(entry, "txbytes")?, rules.fork)
    } else {
        Ok(assemble(fields, entry)?)
    };
    let result = match decoded {
        Ok(transaction) => {
            let mut used = Usage::default();
            execute_transaction(&mut state, &block, rules, &transaction, &mut used)
        }
        Err(error) => Err(error),
    };

    let expected = entry.get("expectException").and_then(Json::text);
    let mut logs = Vec::new();
    match (result, expected) {
        (Ok(_), Some(reason)) => return Err(format!("valid, but expected {reason}")),
        (Err(error), None) => return Err(format!("invalid by {error:?}")),
        (Ok(receipt), None) => logs = receipt.logs,
        (Err(error), Some(reason)) => reasons::check(reason, &Error::Transaction(0, error))?,
    }
    // The old tests, which have no configuration, come from blocks that pay their
    // miner nothing. That makes an empty account before EIP-161, even if the
    // transaction isn't valid.
    if test.get("config").is_none() {
        state.touch(&block.coinbase);
        state.finish_transaction(rules.fork);
    }
    let root = state.commit().map_err(|error| format!("{error:?}"))?;
    if root != hash(entry, "hash")? {
        return Err(format!("the state root is {}", to_hex(&root)));
    }
    let logs = logs_hash(&logs);
    if logs != hash(entry, "logs")? {
        return Err(format!("the hash of the logs is {}", to_hex(&logs)));
    }
    flat.end()
}

pub fn run(contents: &Json, bogota: Rules, report: &mut Report) {
    for (name, test) in contents.members() {
        let post = match test.get("post") {
            Some(post) => post,
            None => {
                report.skip("not a state test");
                continue;
            }
        };
        for (fork, entries) in post.members() {
            let rules = match rules(fork, bogota) {
                Some(rules) => rules,
                None => {
                    report.skip(&format!("fork {fork}"));
                    continue;
                }
            };
            for (i, entry) in entries.items().iter().enumerate() {
                report.check(&format!("{name} {fork} {i}"), run_one(test, &rules, entry));
            }
        }
    }
}
