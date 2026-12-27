// Blocks and transactions as JSON.

use std::sync::Arc;

use chain::{
    Access, Body, Built, Header, Receipt, Rules, Transaction, encode_block, frame_gas_price,
    logs_bloom, most_frame_gas, transaction_hash,
};
use curves::compute_cells;
use evm::{Address, Fork, Hash, Log, TransactionFrame, create_address};
use hashes::keccak256;
use json::{Json, put_hex, put_quantity, to_hex};
use rlp::{Reader, RlpError};
use u256::U256;

use crate::blobs::Sidecar;
use crate::node::Neighbor;

/// The block that something is in.
#[derive(Clone, Copy)]
pub struct View<'a> {
    pub header: &'a Header,
    pub fork: Fork,
    pub prices: Prices,
}

impl<'a> View<'a> {
    pub fn of(header: &'a Header, rules: &Rules) -> View<'a> {
        View {
            header,
            fork: rules.fork,
            prices: Prices {
                base_fee: header.base_fee,
                blob_base_fee: rules.blob_base_fee(header.excess_blob_gas),
            },
        }
    }
}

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
    if built.fork >= Fork::Bogota8288 {
        payload.push(("dependencyProof", data(&built.combined_proof)));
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
pub fn body(version: u64, body: &Body, access_list: &[u8], proof: Option<&[u8]>) -> Json {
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
    if version >= 3 {
        out.push(("dependencyProof", proof.map_or(Json::Null, data)));
    }
    object(out)
}

/// An address with the capital letters of EIP-55, which are a sum of it.
pub fn address(address: &Address) -> String {
    let small = json::to_hex(address);
    let sum = keccak256(&small.as_bytes()[2..]);
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    let mut i = 0;
    while i < 40 {
        let digit = sum[i / 2] >> (4 - 4 * (i % 2)) & 15;
        let letter = small.as_bytes()[2 + i];
        out.push(char::from(if digit >= 8 {
            letter.to_ascii_uppercase()
        } else {
            letter
        }));
        i += 1;
    }
    out
}

/// The header of a block as users see it, as members of an object.
pub fn header(block: View) -> Vec<(&'static str, Json)> {
    let View { header, fork, .. } = block;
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
    ];
    if fork >= Fork::London {
        out.push(("baseFeePerGas", wide(&header.base_fee)));
    }
    if fork >= Fork::Shanghai {
        out.push(("withdrawalsRoot", data(&header.withdrawals_root)));
    }
    if fork >= Fork::Cancun {
        out.push(("blobGasUsed", quantity(header.blob_gas_used)));
        out.push(("excessBlobGas", quantity(header.excess_blob_gas)));
        out.push(("parentBeaconBlockRoot", data(&header.parent_beacon_root)));
    }
    if fork >= Fork::Prague {
        out.push(("requestsHash", data(&header.requests_hash)));
    }
    if fork >= Fork::Amsterdam {
        out.push(("blockAccessListHash", data(&header.access_list_hash)));
        out.push(("slotNumber", quantity(header.slot_number)));
    }
    if fork >= Fork::Bogota8288 {
        out.push(("dependencyProofHash", data(&header.combined_proof_hash)));
        out.push(("blockDepsHash", data(&header.left_out_hash)));
    }
    out
}

/// What became a block's uncle, as users see it.
pub fn ommer(block: View) -> Json {
    let mut out = header(block);
    // Its size is that of a block with nothing in it.
    let none: [&[u8]; 0] = [];
    let encoded = chain::encode_block(&block.header.encode(block.fork), &none, None);
    out.push(("size", quantity(encoded.len() as u64)));
    out.push(("uncles", Json::List(Vec::new())));
    object(out)
}

/// A block as users see it.
pub fn block(block: View, body: &Body, size: usize, with_transactions: bool) -> Json {
    let mut transactions = Vec::with_capacity(body.transactions.len());
    if with_transactions {
        for (index, raw) in body.transactions.iter().enumerate() {
            let shown = transaction(raw, block.fork, Some((block, index)));
            transactions.push(shown.unwrap_or(Json::Null));
        }
    } else {
        transactions = transaction_hashes(body, block.fork);
    }
    block_with(block, body, size, transactions)
}

fn transaction_hashes(body: &Body, fork: Fork) -> Vec<Json> {
    let mut out = Vec::with_capacity(body.transactions.len());
    for raw in &body.transactions {
        out.push(data(&transaction_hash(raw, fork)));
    }
    out
}

pub fn names(all: &[Hash]) -> Vec<Json> {
    all.iter().map(|hash| data(hash)).collect()
}

/// The encoding of the first block of a chain, which has nothing but its header.
pub fn first_block(header: &Header, fork: Fork) -> Vec<u8> {
    let none: &[Vec<u8>] = &[];
    let has_withdrawals = fork >= Fork::Shanghai;
    encode_block(&header.encode(fork), none, has_withdrawals.then_some(none))
}

/// The same with its transactions as somebody has shown them already.
pub fn block_with(block: View, body: &Body, size: usize, transactions: Vec<Json>) -> Json {
    let mut out = header(block);
    out.push(("size", quantity(size as u64)));
    out.push(("transactions", Json::List(transactions)));
    let mut ommers = Vec::with_capacity(body.ommers.len());
    for ommer in &body.ommers {
        ommers.push(keccak256(ommer));
    }
    out.push(("uncles", hashes(&ommers)));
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

pub fn access_list(list: &[Access]) -> Json {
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
        let (flags, bytes) = frame.as_encoded();
        out.push(object(vec![
            ("mode", small(frame.mode)),
            ("flags", small(flags)),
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
            ("data", data(&bytes)),
        ]));
    }
    Json::List(out)
}

/// What gas costs in a block.
#[derive(Clone, Copy)]
pub struct Prices {
    pub base_fee: U256,
    pub blob_base_fee: U256,
}

/// What a transaction pays for each unit of gas. For type 6, which has a limit for
/// its whole fee, it depends on how much gas it has used. Without that this is the
/// price that contracts see.
fn gas_price(
    fork: Fork,
    transaction: &Transaction,
    prices: &Prices,
    gas_used: Option<u64>,
) -> Option<U256> {
    let base_fee = &prices.base_fee;
    if transaction.frames.is_some() {
        let gas = match gas_used {
            Some(gas) => gas,
            None => most_frame_gas(fork, transaction)?,
        };
        return frame_gas_price(fork, transaction, gas, base_fee, &prices.blob_base_fee);
    }
    let price = base_fee.checked_add(&transaction.max_priority_fee)?;
    Some(if price > transaction.max_fee {
        transaction.max_fee
    } else {
        price
    })
}

/// The same for an encoded transaction.
pub fn price_of(raw: &[u8], fork: Fork, prices: &Prices, gas_used: u64) -> Option<U256> {
    // Nobody asks here who has sent it, and to find out would be most of the work.
    gas_price(
        fork,
        &decode(raw, fork, Some([0; 20]))?,
        prices,
        Some(gas_used),
    )
}

/// Reads a transaction. To find out who has sent it is most of the work, if nobody has kept that.
fn decode(raw: &[u8], fork: Fork, sender: Option<Address>) -> Option<Transaction> {
    match sender {
        // Type 6 carries its sender and can lack proofs inside a block.
        Some(sender) if raw.first() != Some(&6) => Transaction::decode_from(raw, fork, sender).ok(),
        _ => Transaction::decode_in_block(raw, fork).ok(),
    }
}

/// A transaction as users see it: one of a valid block with its place in there,
/// or one that waits for a block.
pub fn transaction(raw: &[u8], fork: Fork, place: Option<(View, usize)>) -> Option<Json> {
    known_transaction(raw, fork, None, &transaction_hash(raw, fork), place)
}

/// The same if somebody knows its hash, and maybe also who has sent it.
pub fn known_transaction(
    raw: &[u8],
    fork: Fork,
    sender: Option<Address>,
    hash: &Hash,
    place: Option<(View, usize)>,
) -> Option<Json> {
    let transaction = decode(raw, fork, sender)?;
    let signature = match transaction.frames {
        Some(_) => [u256::ZERO; 3],
        None => signature(raw).ok()?,
    };
    transaction_parts(fork, &transaction, hash, &signature, place)
}

/// The same when its parts are known already.
pub fn transaction_parts(
    fork: Fork,
    transaction: &Transaction,
    hash: &Hash,
    [v, r, s]: &[U256; 3],
    place: Option<(View, usize)>,
) -> Option<Json> {
    let mut out = match place {
        Some((block, index)) => vec![
            ("blockHash", data(&block.header.hash)),
            ("blockNumber", quantity(block.header.number)),
            ("blockTimestamp", quantity(block.header.timestamp)),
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
        ("hash", data(hash)),
        ("type", small(transaction.kind)),
        ("from", data(&transaction.sender)),
        ("to", target(transaction)),
        ("nonce", quantity(transaction.nonce)),
        ("value", wide(&transaction.value)),
        ("input", data(&transaction.data)),
    ]);
    if let Some(id) = transaction.chain_id {
        out.push(("chainId", quantity(id)));
    }
    if !transaction.blob_hashes.is_empty() && transaction.frames.is_none() {
        out.push(("maxFeePerBlobGas", wide(&transaction.max_blob_fee)));
    }
    if !transaction.blob_hashes.is_empty() || transaction.frames.is_some() {
        out.push(("blobVersionedHashes", hashes(&transaction.blob_hashes)));
    }
    // What each unit of gas has cost, or may cost.
    let price = match (place, &transaction.frames) {
        (Some((block, _)), _) => gas_price(fork, transaction, &block.prices, None)?,
        (None, Some(all)) => all.max_priority_fee,
        (None, None) => transaction.max_fee,
    };
    out.push(("gasPrice", wide(&price)));
    if let Some(all) = &transaction.frames {
        out.push(("gas", quantity(most_frame_gas(fork, transaction)?)));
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
        out.push(("authorizationList", authorizations(transaction)));
    }
    if transaction.kind >= 1 {
        out.push(("accessList", access_list(&transaction.access_list)));
        out.push(("yParity", wide(v)));
    }
    out.push(("v", wide(v)));
    out.push(("r", wide(r)));
    out.push(("s", wide(s)));
    Some(object(out))
}

fn target(transaction: &Transaction) -> Json {
    match &transaction.to {
        Some(to) => data(to),
        None => Json::Null,
    }
}

/// Where a log is.
#[derive(Clone, Copy)]
pub struct LogPlace<'a> {
    pub block: View<'a>,
    pub transaction: Hash,
    /// The transaction's place in the block.
    pub index: usize,
    /// How many logs the block has before this transaction's.
    pub before: usize,
}

/// About how long a log is as text, besides its topics and data.
const SIZE_OF_LOG: usize = 450;

/// A log. An answer can have thousands of them, so this writes it without making a tree.
pub fn log(log: &Log, place: &LogPlace, index: usize, is_removed: bool) -> Json {
    let mut out = Vec::new();
    put_log(&mut out, log, place, index, is_removed);
    // It only has names and digits.
    Json::Written(Arc::new(String::from_utf8(out).unwrap_or_default()))
}

/// Adds a log to a text.
pub fn put_log(out: &mut Vec<u8>, log: &Log, place: &LogPlace, index: usize, is_removed: bool) {
    let header = place.block.header;
    out.reserve(SIZE_OF_LOG + 69 * log.topics.len() + 2 * log.data.len());
    out.extend_from_slice(b"{\"address\":\"");
    put_hex(out, &log.address);
    out.extend_from_slice(b"\",\"topics\":[");
    for (count, topic) in log.topics.iter().enumerate() {
        out.extend_from_slice(if count == 0 { b"\"" } else { b",\"" });
        put_hex(out, topic);
        out.push(b'"');
    }
    out.extend_from_slice(b"],\"data\":\"");
    put_hex(out, &log.data);
    out.extend_from_slice(b"\",\"blockHash\":\"");
    put_hex(out, &header.hash);
    out.extend_from_slice(b"\",\"blockNumber\":\"");
    put_quantity(out, header.number);
    out.extend_from_slice(b"\",\"blockTimestamp\":\"");
    put_quantity(out, header.timestamp);
    out.extend_from_slice(b"\",\"transactionHash\":\"");
    put_hex(out, &place.transaction);
    out.extend_from_slice(b"\",\"transactionIndex\":\"");
    put_quantity(out, place.index as u64);
    out.extend_from_slice(b"\",\"logIndex\":\"");
    put_quantity(out, (place.before + index) as u64);
    out.extend_from_slice(b"\",\"removed\":");
    out.extend_from_slice(if is_removed { b"true}" } else { b"false}" });
}

/// The receipt of a transaction as users see it. `gas_before` is what the
/// transactions before it have used.
pub fn receipt(
    raw: &[u8],
    sender: Option<Address>,
    receipt: &Receipt,
    place: &LogPlace,
    gas_before: u64,
) -> Option<Json> {
    let transaction = decode(raw, place.block.fork, sender)?;
    let header = place.block.header;
    let mut logs = Vec::with_capacity(receipt.logs.len());
    for (index, item) in receipt.logs.iter().enumerate() {
        logs.push(log(item, place, index, false));
    }
    let mut bloom = vec![0u8; 256];
    logs_bloom(&mut bloom, &receipt.logs);
    let created = if transaction.to.is_none() && transaction.frames.is_none() {
        data(&create_address(&transaction.sender, transaction.nonce))
    } else {
        Json::Null
    };
    let gas_used = receipt.cumulative_gas.checked_sub(gas_before)?;
    let prices = place.block.prices;
    let mut out = vec![
        ("type", small(transaction.kind)),
        match &receipt.state_root {
            // Before Byzantium, receipts don't say whether it has failed.
            Some(root) => ("root", data(root)),
            None => ("status", quantity(receipt.success as u64)),
        },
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
            wide(&gas_price(
                place.block.fork,
                &transaction,
                &prices,
                Some(gas_used),
            )?),
        ),
        ("from", data(&transaction.sender)),
        ("to", target(&transaction)),
        ("contractAddress", created),
    ];
    let blobs = transaction.blob_hashes.len() as u64;
    if blobs > 0 {
        out.push(("blobGasUsed", quantity(blobs * chain::BLOB_GAS)));
        out.push(("blobGasPrice", wide(&prices.blob_base_fee)));
    }
    if let Some((payer, frames)) = &receipt.frames {
        let mut all = Vec::with_capacity(frames.len());
        let mut before = 0;
        for frame in frames {
            let mut logs = Vec::with_capacity(frame.logs.len());
            for (index, item) in frame.logs.iter().enumerate() {
                logs.push(log(item, place, before + index, false));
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

/// Changes in a block's access list, each with the number of the transaction that
/// made it.
fn changes(
    mut list: Reader,
    name: &str,
    read: fn(&mut Reader) -> Result<Json, RlpError>,
) -> Result<Json, RlpError> {
    let mut out = Vec::new();
    while !list.is_empty() {
        let mut change = list.list()?;
        let index = quantity(change.u64()?);
        out.push(object(vec![("index", index), (name, read(&mut change)?)]));
    }
    Ok(Json::List(out))
}

/// A number as 32 bytes.
fn word(reader: &mut Reader) -> Result<Json, RlpError> {
    Ok(data(&reader.u256()?.to_be_bytes()))
}

/// All that a block has read and changed, from its encoding.
pub fn block_access_list(bytes: &[u8]) -> Result<Json, RlpError> {
    let mut accounts = Reader::of_list(bytes)?;
    let mut out = Vec::new();
    while !accounts.is_empty() {
        let mut account = accounts.list()?;
        let address = data(&account.address()?);
        let (mut written, mut read) = (Vec::new(), Vec::new());
        let mut slots = account.list()?;
        while !slots.is_empty() {
            let mut one = slots.list()?;
            let key = word(&mut one)?;
            let values = changes(one.list()?, "value", word)?;
            written.push(object(vec![("key", key), ("changes", values)]));
        }
        let mut slots = account.list()?;
        while !slots.is_empty() {
            read.push(word(&mut slots)?);
        }
        let balances = changes(account.list()?, "value", |value| Ok(wide(&value.u256()?)))?;
        let nonces = changes(account.list()?, "value", |value| Ok(quantity(value.u64()?)))?;
        let codes = changes(account.list()?, "code", |value| Ok(data(value.bytes()?)))?;
        out.push(object(vec![
            ("address", address),
            ("storageChanges", Json::List(written)),
            ("storageReads", Json::List(read)),
            ("balanceChanges", balances),
            ("nonceChanges", nonces),
            ("codeChanges", codes),
        ]));
    }
    Ok(Json::List(out))
}

/// Another node, as geth shows it.
pub fn neighbor(other: &Neighbor) -> Json {
    let id = other.enode.strip_prefix("enode://").unwrap_or("");
    let id = id.split('@').next().unwrap_or("");
    object(vec![
        ("enode", text(&other.enode)),
        ("id", text(id)),
        ("name", text(&other.name)),
        (
            "caps",
            Json::List(vec![Json::Text(format!("eth/{}", other.version))]),
        ),
        (
            "network",
            object(vec![
                ("localAddress", text(&other.own_address)),
                ("remoteAddress", text(&other.address)),
                ("inbound", Json::Bool(other.has_called)),
                ("trusted", Json::Bool(false)),
                ("static", Json::Bool(false)),
            ]),
        ),
        (
            "protocols",
            object(vec![(
                "eth",
                object(vec![(
                    "version",
                    Json::Number(format!("{}", other.version)),
                )]),
            )]),
        ),
    ])
}
