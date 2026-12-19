// Blocks and transactions as JSON.

use chain::{Access, Body, Built, Receipt, Rules, Transaction, logs_bloom, transaction_hash};
use curves::compute_cells;
use evm::{Fork, Hash, Log, TransactionFrame, create_address};
use json::{Json, to_hex};
use rlp::{Reader, RlpError};
use u256::U256;

use crate::blobs::Sidecar;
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
pub fn payload(version: u64, built: &Built, blobs: &Sidecar) -> Json {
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
        let bundle = vec![
            ("commitments", list_of_data(&blobs.commitments)),
            ("proofs", list_of_data(&blobs.proofs)),
            ("blobs", list_of_data(&blobs.blobs)),
        ];
        out.push(("blobsBundle", object(bundle)));
        out.push(("shouldOverrideBuilder", Json::Bool(false)));
    }
    if version >= 4 {
        out.push(("executionRequests", list_of_data(&built.requests)));
    }
    object(out)
}

/// One of the things that `engine_getBlobs` returns. From version 4 on it has only
/// the cells in these columns.
pub fn blob(version: u64, blobs: &Sidecar, index: usize, columns: &[usize]) -> Json {
    let blob = &blobs.blobs[index];
    let proofs = blobs.proofs_of(index);
    if version == 1 {
        return object(vec![("blob", data(blob)), ("proof", data(&proofs[0]))]);
    }
    if version < 4 {
        return object(vec![("blob", data(blob)), ("proofs", list_of_data(proofs))]);
    }
    // A blob that has been checked has all cells.
    let all = compute_cells(blob).unwrap_or_default();
    let (mut cells, mut their_proofs) = (Vec::new(), Vec::new());
    for column in columns {
        cells.push(all.get(*column).map_or(Json::Null, |cell| data(cell)));
        their_proofs.push(data(&proofs[*column]));
    }
    object(vec![
        ("blob_cells", Json::List(cells)),
        ("proofs", Json::List(their_proofs)),
    ])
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
            transaction(raw, known.fork, Some((known, index))).unwrap_or(Json::Null)
        } else {
            data(&transaction_hash(raw, known.fork))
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

/// What a transaction pays for each unit of gas. For type 6 this is the price
/// without what its limit for the whole fee may take off.
fn gas_price(transaction: &Transaction, base_fee: &U256) -> Option<U256> {
    if let Some(all) = &transaction.frames {
        return base_fee.checked_add(&all.max_priority_fee);
    }
    let price = base_fee.checked_add(&transaction.max_priority_fee)?;
    Some(if price > transaction.max_fee {
        transaction.max_fee
    } else {
        price
    })
}

/// The same for an encoded transaction.
pub fn price_of(raw: &[u8], fork: Fork, base_fee: &U256) -> Option<U256> {
    gas_price(&Transaction::decode(raw, fork).ok()?, base_fee)
}

/// A transaction as users see it: one of a valid block with its place in there,
/// or one that waits for a block.
pub fn transaction(raw: &[u8], fork: Fork, place: Option<(&Known, usize)>) -> Option<Json> {
    let transaction = Transaction::decode(raw, fork).ok()?;
    let mut out = match place {
        Some((known, index)) => vec![
            ("blockHash", data(&known.header.hash)),
            ("blockNumber", quantity(known.header.number)),
            ("blockTimestamp", quantity(known.header.timestamp)),
            ("transactionIndex", quantity(index as u64)),
        ],
        None => vec![
            ("blockHash", Json::Null),
            ("blockNumber", Json::Null),
            ("blockTimestamp", Json::Null),
            ("transactionIndex", Json::Null),
        ],
    };
    out.extend(vec![
        ("hash", data(&transaction_hash(raw, fork))),
        ("type", small(transaction.kind)),
        ("from", data(&transaction.sender)),
        ("to", target(&transaction)),
        ("nonce", quantity(transaction.nonce)),
        ("value", wide(&transaction.value)),
        ("input", data(&transaction.data)),
    ]);
    if let Some(id) = transaction.chain_id {
        out.push(("chainId", quantity(id)));
    }
    if !transaction.blob_hashes.is_empty() {
        out.push(("maxFeePerBlobGas", wide(&transaction.max_blob_fee)));
        out.push(("blobVersionedHashes", hashes(&transaction.blob_hashes)));
    }
    // What each unit of gas has cost, or may cost.
    let price = match (place, &transaction.frames) {
        (Some((known, _)), _) => gas_price(&transaction, &known.header.base_fee)?,
        (None, Some(all)) => all.max_priority_fee,
        (None, None) => transaction.max_fee,
    };
    out.push(("gasPrice", wide(&price)));
    if let Some(all) = &transaction.frames {
        out.push(("maxFee", wide(&all.max_fee)));
        out.push(("maxPriorityFeePerGas", wide(&all.max_priority_fee)));
        out.push(("sender", data(&transaction.sender)));
        out.push(("frames", frames(&all.frames)));
        return Some(object(out));
    }
    out.push(("gas", quantity(transaction.gas)));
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

fn target(transaction: &Transaction) -> Json {
    match &transaction.to {
        Some(to) => data(to),
        None => Json::Null,
    }
}

/// Where a log is.
pub struct LogPlace<'a> {
    pub block: &'a Known,
    pub transaction: Hash,
    /// The transaction's place in the block.
    pub index: usize,
    /// How many logs the block has before this transaction's.
    pub before: usize,
}

pub fn log(log: &Log, place: &LogPlace, index: usize) -> Json {
    let header = &place.block.header;
    object(vec![
        ("address", data(&log.address)),
        ("topics", hashes(&log.topics)),
        ("data", data(&log.data)),
        ("blockHash", data(&header.hash)),
        ("blockNumber", quantity(header.number)),
        ("blockTimestamp", quantity(header.timestamp)),
        ("transactionHash", data(&place.transaction)),
        ("transactionIndex", quantity(place.index as u64)),
        ("logIndex", quantity((place.before + index) as u64)),
        ("removed", Json::Bool(false)),
    ])
}

/// The receipt of a transaction as users see it. `gas_before` is what the
/// transactions before it have used.
pub fn receipt(
    raw: &[u8],
    receipt: &Receipt,
    place: &LogPlace,
    gas_before: u64,
    rules: &Rules,
) -> Option<Json> {
    let transaction = Transaction::decode(raw, place.block.fork).ok()?;
    let header = &place.block.header;
    let mut logs = Vec::with_capacity(receipt.logs.len());
    for (index, item) in receipt.logs.iter().enumerate() {
        logs.push(log(item, place, index));
    }
    let mut bloom = vec![0u8; 256];
    logs_bloom(&mut bloom, &receipt.logs);
    let created = if transaction.to.is_none() && transaction.frames.is_none() {
        data(&create_address(&transaction.sender, transaction.nonce))
    } else {
        Json::Null
    };
    let gas_used = receipt.cumulative_gas.checked_sub(gas_before)?;
    let mut out = vec![
        ("type", small(transaction.kind)),
        ("status", quantity(receipt.success as u64)),
        ("cumulativeGasUsed", quantity(receipt.cumulative_gas)),
        ("logs", Json::List(logs)),
        ("logsBloom", data(&bloom)),
        ("transactionHash", data(&place.transaction)),
        ("transactionIndex", quantity(place.index as u64)),
        ("blockHash", data(&header.hash)),
        ("blockNumber", quantity(header.number)),
        ("gasUsed", quantity(gas_used)),
        (
            "effectiveGasPrice",
            wide(&gas_price(&transaction, &header.base_fee)?),
        ),
        ("from", data(&transaction.sender)),
        ("to", target(&transaction)),
        ("contractAddress", created),
    ];
    let blobs = transaction.blob_hashes.len() as u64;
    if blobs > 0 {
        let price = rules.blob_base_fee(header.excess_blob_gas);
        out.push(("blobGasUsed", quantity(blobs * chain::BLOB_GAS)));
        out.push(("blobGasPrice", wide(&price)));
    }
    if let Some((payer, frames)) = &receipt.frames {
        let mut all = Vec::with_capacity(frames.len());
        let mut before = 0;
        for frame in frames {
            let mut logs = Vec::with_capacity(frame.logs.len());
            for (index, item) in frame.logs.iter().enumerate() {
                logs.push(log(item, place, before + index));
            }
            before += frame.logs.len();
            all.push(object(vec![
                ("status", small(frame.status)),
                ("gasUsed", quantity(frame.gas + frame.state_gas)),
                ("executionGasUsed", quantity(frame.gas)),
                ("stateGasUsed", quantity(frame.state_gas)),
                ("logs", Json::List(logs)),
            ]));
        }
        out.push(("payer", data(payer)));
        out.push(("frameReceipts", Json::List(all)));
    }
    Some(object(out))
}
