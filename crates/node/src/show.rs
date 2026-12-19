// Blocks and transactions as JSON.

use chain::{Access, Body, Built, Transaction, transaction_hash};
use evm::{Fork, Hash, TransactionFrame};
use json::{Json, to_hex};
use rlp::{Reader, RlpError};
use u256::U256;

use crate::node::Known;

pub fn data(bytes: &[u8]) -> Json {
    Json::Text(to_hex(bytes))
}

pub fn text(text: &str) -> Json {
    Json::Text(String::from(text))
}

pub fn quantity(value: u64) -> Json {
    Json::Text(format!("{value:#x}"))
}

pub fn wide(value: &U256) -> Json {
    let digits = to_hex(&value.to_be_bytes());
    let mut start = 2;
    while start < 65 && digits.as_bytes()[start] == b'0' {
        start += 1;
    }
    Json::Text(format!("0x{}", &digits[start..]))
}

fn small(value: u8) -> Json {
    quantity(value as u64)
}

pub fn object(members: Vec<(&str, Json)>) -> Json {
    let mut out = Vec::with_capacity(members.len());
    for (name, value) in members {
        out.push((String::from(name), value));
    }
    Json::Object(out)
}

pub fn list_of_data(items: &[Vec<u8>]) -> Json {
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(data(item));
    }
    Json::List(out)
}

fn hashes(items: &[Hash]) -> Json {
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(data(item));
    }
    Json::List(out)
}

fn withdrawal(raw: &[u8]) -> Result<Json, RlpError> {
    let mut fields = Reader::of_list(raw)?;
    Ok(object(vec![
        ("index", quantity(fields.u64()?)),
        ("validatorIndex", quantity(fields.u64()?)),
        ("address", data(&fields.address()?)),
        ("amount", quantity(fields.u64()?)),
    ]))
}

pub fn withdrawals(items: &[Vec<u8>]) -> Json {
    let mut out = Vec::with_capacity(items.len());
    for raw in items {
        // These are of valid blocks, so there is nothing that can't be read.
        out.push(withdrawal(raw).unwrap_or(Json::Null));
    }
    Json::List(out)
}

/// What `engine_getPayload` returns.
pub fn payload(version: u64, built: &Built) -> Json {
    let header = &built.header;
    let mut payload = vec![
        ("parentHash", data(&header.parent_hash)),
        ("feeRecipient", data(&header.coinbase)),
        ("stateRoot", data(&header.state_root)),
        ("receiptsRoot", data(&header.receipts_root)),
        ("logsBloom", data(&header.logs_bloom)),
        ("prevRandao", data(&header.prev_randao)),
        ("blockNumber", quantity(header.number)),
        ("gasLimit", quantity(header.gas_limit)),
        ("gasUsed", quantity(header.gas_used)),
        ("timestamp", quantity(header.timestamp)),
        ("extraData", data(&header.extra_data)),
        ("baseFeePerGas", wide(&header.base_fee)),
        ("blockHash", data(&header.hash)),
        ("transactions", list_of_data(&built.transactions)),
    ];
    if built.fork >= Fork::Shanghai {
        payload.push(("withdrawals", withdrawals(&built.withdrawals)));
    }
    if built.fork >= Fork::Cancun {
        payload.push(("blobGasUsed", quantity(header.blob_gas_used)));
        payload.push(("excessBlobGas", quantity(header.excess_blob_gas)));
    }
    if built.fork >= Fork::Amsterdam {
        payload.push(("blockAccessList", data(&built.access_list)));
        payload.push(("slotNumber", quantity(header.slot_number)));
    }
    if version == 1 {
        return object(payload);
    }
    let mut out = vec![
        ("executionPayload", object(payload)),
        ("blockValue", wide(&built.fees)),
    ];
    if version >= 3 {
        // This node's own blocks have no blobs.
        let bundle = vec![
            ("commitments", Json::List(Vec::new())),
            ("proofs", Json::List(Vec::new())),
            ("blobs", Json::List(Vec::new())),
        ];
        out.push(("blobsBundle", object(bundle)));
        out.push(("shouldOverrideBuilder", Json::Bool(false)));
    }
    if version >= 4 {
        out.push(("executionRequests", list_of_data(&built.requests)));
    }
    object(out)
}

/// One of the things that `engine_getPayloadBodies` returns.
pub fn body(version: u64, body: &Body, access_list: &[u8]) -> Json {
    let mut out = vec![
        ("transactions", list_of_data(&body.transactions)),
        (
            "withdrawals",
            match &body.withdrawals {
                Some(items) => withdrawals(items),
                None => Json::Null,
            },
        ),
    ];
    if version >= 2 {
        let list = if access_list.is_empty() {
            Json::Null
        } else {
            data(access_list)
        };
        out.push(("blockAccessList", list));
    }
    object(out)
}

/// A block as users see it.
pub fn block(known: &Known, body: &Body, size: usize, with_transactions: bool) -> Json {
    let header = &known.header;
    let mut out = vec![
        ("number", quantity(header.number)),
        ("hash", data(&header.hash)),
        ("parentHash", data(&header.parent_hash)),
        ("nonce", data(&header.nonce)),
        ("mixHash", data(&header.prev_randao)),
        ("sha3Uncles", data(&header.ommers_hash)),
        ("logsBloom", data(&header.logs_bloom)),
        ("stateRoot", data(&header.state_root)),
        ("miner", data(&header.coinbase)),
        ("difficulty", wide(&header.difficulty)),
        ("extraData", data(&header.extra_data)),
        ("gasLimit", quantity(header.gas_limit)),
        ("gasUsed", quantity(header.gas_used)),
        ("timestamp", quantity(header.timestamp)),
        ("transactionsRoot", data(&header.transactions_root)),
        ("receiptsRoot", data(&header.receipts_root)),
        ("baseFeePerGas", wide(&header.base_fee)),
    ];
    if known.fork >= Fork::Shanghai {
        out.push(("withdrawalsRoot", data(&header.withdrawals_root)));
    }
    if known.fork >= Fork::Cancun {
        out.push(("blobGasUsed", quantity(header.blob_gas_used)));
        out.push(("excessBlobGas", quantity(header.excess_blob_gas)));
        out.push(("parentBeaconBlockRoot", data(&header.parent_beacon_root)));
    }
    if known.fork >= Fork::Prague {
        out.push(("requestsHash", data(&header.requests_hash)));
    }
    if known.fork >= Fork::Amsterdam {
        out.push(("blockAccessListHash", data(&header.access_list_hash)));
        out.push(("slotNumber", quantity(header.slot_number)));
    }
    out.push(("size", quantity(size as u64)));
    let mut transactions = Vec::with_capacity(body.transactions.len());
    let mut index = 0;
    while index < body.transactions.len() {
        let raw = &body.transactions[index];
        transactions.push(if with_transactions {
            transaction(raw, known, index).unwrap_or(Json::Null)
        } else {
            data(&transaction_hash(raw))
        });
        index += 1;
    }
    out.push(("transactions", Json::List(transactions)));
    out.push(("uncles", Json::List(Vec::new())));
    if let Some(items) = &body.withdrawals {
        out.push(("withdrawals", withdrawals(items)));
    }
    object(out)
}

/// The last three fields of a transaction of type 0 to 4, its signature.
fn signature(raw: &[u8]) -> Result<[U256; 3], RlpError> {
    let start = if raw[0] < 0xc0 { 1 } else { 0 };
    let mut fields = Reader::of_list(&raw[start..])?;
    let mut last = [u256::ZERO; 3];
    while !fields.is_empty() {
        if fields.next_is_list() {
            fields.raw()?;
        } else {
            let value = U256::from_be_slice(last_bytes(fields.bytes()?));
            last = [last[1], last[2], value];
        }
    }
    Ok(last)
}

/// What fits into a number.
fn last_bytes(bytes: &[u8]) -> &[u8] {
    if bytes.len() > 32 {
        &bytes[bytes.len() - 32..]
    } else {
        bytes
    }
}

fn access_list(list: &[Access]) -> Json {
    let mut out = Vec::with_capacity(list.len());
    for access in list {
        let mut slots = Vec::with_capacity(access.slots.len());
        for slot in &access.slots {
            slots.push(data(&slot.to_be_bytes()));
        }
        out.push(object(vec![
            ("address", data(&access.address)),
            ("storageKeys", Json::List(slots)),
        ]));
    }
    Json::List(out)
}

fn authorizations(transaction: &Transaction) -> Json {
    let mut out = Vec::with_capacity(transaction.authorizations.len());
    for item in &transaction.authorizations {
        out.push(object(vec![
            ("chainId", wide(&item.chain_id)),
            ("address", data(&item.address)),
            ("nonce", quantity(item.nonce)),
            ("yParity", small(item.y_parity)),
            ("r", wide(&item.r)),
            ("s", wide(&item.s)),
        ]));
    }
    Json::List(out)
}

fn frames(all: &[TransactionFrame]) -> Json {
    let mut out = Vec::with_capacity(all.len());
    for frame in all {
        out.push(object(vec![
            ("mode", small(frame.mode)),
            ("flags", small(frame.flags)),
            (
                "target",
                match &frame.to {
                    Some(to) => data(to),
                    None => Json::Null,
                },
            ),
            ("executionGas", quantity(frame.gas)),
            ("stateGas", quantity(frame.state_gas)),
            ("value", wide(&frame.value)),
            ("data", data(&frame.data)),
        ]));
    }
    Json::List(out)
}

/// A transaction of a valid block as users see it.
pub fn transaction(raw: &[u8], known: &Known, index: usize) -> Option<Json> {
    let header = &known.header;
    let transaction = Transaction::decode(raw).ok()?;
    let mut out = vec![
        ("blockHash", data(&header.hash)),
        ("blockNumber", quantity(header.number)),
        ("transactionIndex", quantity(index as u64)),
        ("hash", data(&transaction_hash(raw))),
        ("type", small(transaction.kind)),
        ("from", data(&transaction.sender)),
        (
            "to",
            match &transaction.to {
                Some(to) => data(to),
                None => Json::Null,
            },
        ),
        ("nonce", quantity(transaction.nonce)),
        ("value", wide(&transaction.value)),
        ("input", data(&transaction.data)),
    ];
    if let Some(id) = transaction.chain_id {
        out.push(("chainId", quantity(id)));
    }
    if !transaction.blob_hashes.is_empty() {
        out.push(("maxFeePerBlobGas", wide(&transaction.max_blob_fee)));
        out.push(("blobVersionedHashes", hashes(&transaction.blob_hashes)));
    }
    // What each unit of gas has cost.
    let base_fee = &header.base_fee;
    if let Some(all) = &transaction.frames {
        let price = base_fee.checked_add(&all.max_priority_fee)?;
        out.push(("gasPrice", wide(&price)));
        out.push(("maxFee", wide(&all.max_fee)));
        out.push(("maxPriorityFeePerGas", wide(&all.max_priority_fee)));
        out.push(("sender", data(&transaction.sender)));
        out.push(("frames", frames(&all.frames)));
        return Some(object(out));
    }
    let mut price = base_fee.checked_add(&transaction.max_priority_fee)?;
    if price > transaction.max_fee {
        price = transaction.max_fee;
    }
    out.push(("gas", quantity(transaction.gas)));
    out.push(("gasPrice", wide(&price)));
    if transaction.kind >= 2 {
        out.push(("maxFeePerGas", wide(&transaction.max_fee)));
        let tip = wide(&transaction.max_priority_fee);
        out.push(("maxPriorityFeePerGas", tip));
    }
    if transaction.kind == 4 {
        out.push(("authorizationList", authorizations(&transaction)));
    }
    let [v, r, s] = signature(raw).ok()?;
    if transaction.kind >= 1 {
        out.push(("accessList", access_list(&transaction.access_list)));
        out.push(("yParity", wide(&v)));
    }
    out.push(("v", wide(&v)));
    out.push(("r", wide(&r)));
    out.push(("s", wide(&s)));
    Some(object(out))
}
