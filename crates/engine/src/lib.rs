// The parameters of the Engine API, by which the consensus layer hands over
// blocks, says which of them is the head, and asks for new ones.

mod ahead;
mod guest;

use std::sync::Arc;

pub use ahead::{Ahead, Readers, Underway};
pub use guest::run_guest;

use chain::requests_hash;
use chain::{Attributes, Config, Header, Made, NO_OMMERS, Transaction, blob_hashes, encode_block};
use chain::{MOST_PROOF_SIZE, hash_of_signed, left_out};
use evm::{Accesses, Address, Fork, Hash};
use hashes::keccak256;
use json::Json;
use rlp::{Reader, put_bytes, put_list, put_u64};
use trie::ordered_root;
use u256::U256;

/// Why some parameters aren't taken, before a block is run.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PayloadError {
    /// The parameters aren't those of this version of the method.
    Parameters(&'static str),
    /// This version of the method isn't for the fork at the payload's time.
    UnsupportedFork,
    /// What is wanted in a new block is incomplete or can't be.
    Attributes(&'static str),
    /// The header that the payload stands for has another hash.
    BlockHash,
    /// The blobs aren't those that the consensus layer expects.
    VersionedHashes,
    /// Something in the block makes it invalid, whatever its header says.
    Block(chain::Error),
}

impl PayloadError {
    /// The code of the JSON-RPC error. The other reasons aren't errors of the
    /// call, which says that the payload is invalid.
    pub fn code(&self) -> Option<i64> {
        match self {
            PayloadError::Parameters(_) => Some(-32602),
            PayloadError::UnsupportedFork => Some(-38005),
            PayloadError::Attributes(_) => Some(-38003),
            PayloadError::BlockHash | PayloadError::VersionedHashes | PayloadError::Block(_) => {
                None
            }
        }
    }
}

/// A block from the consensus layer.
#[derive(Clone, Debug)]
pub struct Payload {
    pub hash: Hash,
    pub parent_hash: Hash,
    pub number: u64,
    /// The encoded block, for `chain::execute_block`.
    pub block: Arc<Vec<u8>>,
    /// What the block reads and changes, from Amsterdam on.
    pub access_list: Vec<u8>,
    /// Transactions that the consensus layer wants to see in there (EIP-7805).
    pub listed: Vec<Vec<u8>>,
    /// The proof for the signatures that the block leaves out (EIP-8288), if somebody has
    /// sent one. It can be empty.
    pub combined_proof: Option<Vec<u8>>,
    /// What was made of the block and its access list on the way.
    pub made: Made,
}

impl Payload {
    /// How many bytes it has.
    pub fn size(&self) -> usize {
        let proof = self.combined_proof.as_ref().map_or(0, Vec::len);
        self.block.len() + self.access_list.len() + proof
    }

    /// Says what is wrong if a part of the payload can't be read at all, for payloads that
    /// `read_payload` has made. That makes it invalid even if nobody can run the block yet.
    pub fn broken_part(&self) -> Option<&'static str> {
        if self.made.transactions_root.is_none() {
            return Some("a transaction is empty or ends elsewhere than it says");
        }
        if self.made.access_list_hash.is_some() && self.made.list.is_none() {
            return Some("the access list can't be read");
        }
        None
    }
}

/// A member, where null is the same as missing.
fn member<'a>(object: &'a Json, name: &str) -> Option<&'a Json> {
    match object.get(name) {
        Some(Json::Null) => None,
        found => found,
    }
}

fn bytes(object: &Json, name: &'static str) -> Result<Vec<u8>, PayloadError> {
    let value = member(object, name).ok_or(PayloadError::Parameters(name))?;
    value.bytes().ok_or(PayloadError::Parameters(name))
}

fn sized(object: &Json, name: &'static str, size: usize) -> Result<Vec<u8>, PayloadError> {
    let value = bytes(object, name)?;
    if value.len() != size {
        return Err(PayloadError::Parameters(name));
    }
    Ok(value)
}

fn to_hash(value: &Json, name: &'static str) -> Result<Hash, PayloadError> {
    let bytes = value.bytes().ok_or(PayloadError::Parameters(name))?;
    if bytes.len() != 32 {
        return Err(PayloadError::Parameters(name));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn hash(object: &Json, name: &'static str) -> Result<Hash, PayloadError> {
    let value = member(object, name).ok_or(PayloadError::Parameters(name))?;
    to_hash(value, name)
}

fn number(object: &Json, name: &'static str) -> Result<U256, PayloadError> {
    let value = bytes(object, name)?;
    if value.is_empty() || value.len() > 32 {
        return Err(PayloadError::Parameters(name));
    }
    Ok(U256::from_be_slice(&value))
}

fn small(object: &Json, name: &'static str) -> Result<u64, PayloadError> {
    let value = number(object, name)?.to_u64();
    value.ok_or(PayloadError::Parameters(name))
}

fn list<'a>(value: Option<&'a Json>, name: &'static str) -> Result<&'a [Json], PayloadError> {
    match value {
        Some(Json::List(items)) => Ok(items),
        _ => Err(PayloadError::Parameters(name)),
    }
}

fn list_of_bytes(value: Option<&Json>, name: &'static str) -> Result<Vec<Vec<u8>>, PayloadError> {
    let mut out = Vec::new();
    for item in list(value, name)? {
        out.push(item.bytes().ok_or(PayloadError::Parameters(name))?);
    }
    Ok(out)
}

/// Encodes withdrawals as the trie of them has them.
pub fn read_withdrawals(value: &Json) -> Result<Vec<Vec<u8>>, PayloadError> {
    withdrawals(Some(value))
}

fn withdrawals(value: Option<&Json>) -> Result<Vec<Vec<u8>>, PayloadError> {
    let mut out = Vec::new();
    for item in list(value, "withdrawals")? {
        let (index, validator) = (small(item, "index")?, small(item, "validatorIndex")?);
        let address = sized(item, "address", 20)?;
        let amount = small(item, "amount")?;
        out.push(encode_withdrawal(index, validator, &address, amount));
    }
    Ok(out)
}

fn encode_withdrawal(index: u64, validator: u64, address: &[u8], amount: u64) -> Vec<u8> {
    let mut fields = Vec::new();
    put_u64(&mut fields, index);
    put_u64(&mut fields, validator);
    put_bytes(&mut fields, address);
    put_u64(&mut fields, amount);
    let mut whole = Vec::new();
    put_list(&mut whole, &fields);
    whole
}

/// Checks that the requests to the consensus layer have some data each, and
/// are in the order of their types, with no type twice.
fn check_requests(requests: &[Vec<u8>]) -> Result<(), PayloadError> {
    let mut i = 0;
    while i < requests.len() {
        if requests[i].len() < 2 || (i > 0 && requests[i - 1][0] >= requests[i][0]) {
            return Err(PayloadError::Parameters("executionRequests"));
        }
        i += 1;
    }
    Ok(())
}

/// Checks the hashes of all blobs. A transaction that can't be read is left to
/// the block's execution, which says what is wrong with it.
fn check_blobs(fork: Fork, transactions: &[&[u8]], wanted: &[Hash]) -> Result<(), PayloadError> {
    // Their hashes can be read without the rest of each transaction, which takes long. If
    // those are the ones that are wanted, all of it can't give other ones.
    if blobs_alone(transactions).as_deref() == Some(wanted) {
        return Ok(());
    }
    let mut found = Vec::new();
    for bytes in transactions {
        if bytes.is_empty() || (bytes[0] != 3 && bytes[0] != 6) {
            continue;
        }
        match Transaction::decode_in_block(bytes, fork) {
            Ok(transaction) => found.extend_from_slice(&transaction.blob_hashes),
            Err(_) => return Ok(()),
        }
    }
    if found != wanted {
        return Err(PayloadError::VersionedHashes);
    }
    Ok(())
}

fn blobs_alone(transactions: &[&[u8]]) -> Option<Vec<Hash>> {
    let mut found = Vec::new();
    for bytes in transactions {
        found.extend_from_slice(&blob_hashes(bytes).ok()?);
    }
    Some(found)
}

/// Whether a transaction ends where it says so, if it is of type 0. All others get their lengths
/// from the block. That gets those of type 0 without their borders, so with others it would have
/// other transactions than its root stands for.
fn is_whole(transaction: &[u8]) -> bool {
    let mut reader = Reader::new(transaction);
    !transaction.is_empty()
        && (!reader.next_is_list() || (reader.raw().is_ok() && reader.is_empty()))
}

/// Whether a version of the method takes blocks of a fork.
fn is_for(version: u64, fork: Fork) -> bool {
    match fork {
        Fork::Paris => version == 1 || version == 2,
        Fork::Shanghai => version == 2,
        Fork::Cancun => version == 3,
        Fork::Prague | Fork::Osaka => version == 4,
        Fork::Amsterdam => version == 5,
        // The test networks of this fork have no lists of transactions, and use version 5.
        Fork::Bogota | Fork::Bogota1 | Fork::Bogota9000 => version == 5 || version == 6,
        Fork::Bogota8288 | Fork::Bogota8288V2 => version == 7,
        // Blocks from before the merge come from no consensus layer.
        _ => false,
    }
}

/// Reads the parameters of a version of `engine_newPayload`, from 1 to 7, and
/// checks what can be checked without the parent. `ahead` is what somebody has read of them
/// already.
pub fn read_payload(
    config: &Config,
    version: u64,
    parameters: &[Json],
    ahead: Option<Ahead>,
) -> Result<Payload, PayloadError> {
    let count = match version {
        1 | 2 => 1,
        3 => 3,
        4 | 5 | 7 => 4,
        6 => 5,
        _ => return Err(PayloadError::UnsupportedFork),
    };
    if parameters.len() != count {
        return Err(PayloadError::Parameters("their number"));
    }
    let payload = &parameters[0];
    let has_withdrawals = member(payload, "withdrawals").is_some();
    let has_blobs = member(payload, "blobGasUsed").is_some();
    if (version == 1 && has_withdrawals) || (version >= 3 && !has_withdrawals) {
        return Err(PayloadError::Parameters("withdrawals"));
    }
    if has_blobs != (version >= 3) || member(payload, "excessBlobGas").is_some() != has_blobs {
        return Err(PayloadError::Parameters("blobGasUsed or excessBlobGas"));
    }
    if member(payload, "slotNumber").is_some() != (version >= 5)
        || member(payload, "blockAccessList").is_some() != (version >= 5)
    {
        return Err(PayloadError::Parameters("slotNumber or blockAccessList"));
    }
    if member(payload, "dependencyProof").is_some() != (version >= 7) {
        return Err(PayloadError::Parameters("dependencyProof"));
    }

    let mut made = Made::default();
    let mut read_list = None;
    let mut read = Vec::new();
    let incoming;
    let mut transactions = None;
    if let Some(ahead) = ahead {
        incoming = ahead.transactions;
        transactions = incoming.all_bytes();
        made.transactions_root = Some(ahead.root);
        made.transactions = Some(Arc::clone(&incoming));
        read_list = ahead.list;
    }
    let transactions = match transactions {
        Some(transactions) => transactions,
        None => {
            read = list_of_bytes(member(payload, "transactions"), "transactions")?;
            read.iter().map(Vec::as_slice).collect()
        }
    };
    let transactions_root = match made.transactions_root {
        Some(root) => root,
        None => ordered_root(&read),
    };
    if transactions.iter().all(|raw| is_whole(raw)) {
        made.transactions_root = Some(transactions_root);
    } else {
        // Whoever runs the block has to look for itself.
        made.transactions_root = None;
        made.transactions = None;
    }
    let mut header = Header {
        hash: hash(payload, "blockHash")?,
        parent_hash: hash(payload, "parentHash")?,
        ommers_hash: NO_OMMERS,
        coinbase: [0; 20],
        state_root: hash(payload, "stateRoot")?,
        transactions_root,
        receipts_root: hash(payload, "receiptsRoot")?,
        logs_bloom: sized(payload, "logsBloom", 256)?,
        difficulty: u256::ZERO,
        number: small(payload, "blockNumber")?,
        gas_limit: small(payload, "gasLimit")?,
        gas_used: small(payload, "gasUsed")?,
        timestamp: small(payload, "timestamp")?,
        extra_data: bytes(payload, "extraData")?,
        prev_randao: hash(payload, "prevRandao")?,
        nonce: vec![0; 8],
        base_fee: number(payload, "baseFeePerGas")?,
        withdrawals_root: [0; 32],
        blob_gas_used: 0,
        excess_blob_gas: 0,
        parent_beacon_root: [0; 32],
        requests_hash: [0; 32],
        access_list_hash: [0; 32],
        slot_number: 0,
        combined_proof_hash: [0; 32],
        left_out_hash: [0; 32],
    };
    header
        .coinbase
        .copy_from_slice(&sized(payload, "feeRecipient", 20)?);
    let mut paid = Vec::new();
    if has_withdrawals {
        paid = withdrawals(member(payload, "withdrawals"))?;
        header.withdrawals_root = ordered_root(&paid);
    }
    if version >= 3 {
        header.blob_gas_used = small(payload, "blobGasUsed")?;
        header.excess_blob_gas = small(payload, "excessBlobGas")?;
        header.parent_beacon_root = to_hash(&parameters[2], "parentBeaconBlockRoot")?;
    }
    if version >= 4 {
        let requests = list_of_bytes(Some(&parameters[3]), "executionRequests")?;
        check_requests(&requests)?;
        header.requests_hash = requests_hash(&requests);
    }
    let mut access_list = Vec::new();
    if version >= 5 {
        (access_list, header.access_list_hash) = match read_list {
            Some(read) => {
                made.list = read.decoded;
                (read.bytes, read.hash)
            }
            None => {
                let read = bytes(payload, "blockAccessList")?;
                let hash = keccak256(&read);
                made.list = Accesses::decode(&read).ok().map(Arc::new);
                (read, hash)
            }
        };
        made.access_list_hash = Some(header.access_list_hash);
        header.slot_number = small(payload, "slotNumber")?;
    }
    let mut combined_proof = None;
    if version >= 7 {
        // DATA requires a 0x prefix and two hex digits per byte, even for an empty proof.
        let proof = member(payload, "dependencyProof")
            .and_then(Json::text)
            .filter(|text| text.starts_with("0x") && text.len() % 2 == 0)
            .and_then(json::hex)
            .ok_or(PayloadError::Parameters("dependencyProof"))?;
        combined_proof = Some(proof);
    }

    let fork = match config.rules_at(header.timestamp) {
        Some(rules) if is_for(version, rules.fork) => rules.fork,
        _ => return Err(PayloadError::UnsupportedFork),
    };
    if has_withdrawals != (fork >= Fork::Shanghai) {
        return Err(PayloadError::Parameters("withdrawals"));
    }
    if let Some(proof) = &combined_proof {
        if proof.len() > MOST_PROOF_SIZE {
            return Err(PayloadError::Block(chain::Error::CombinedProofSize));
        }
        let all = left_out(&transactions, fork).map_err(PayloadError::Block)?;
        header.combined_proof_hash = keccak256(proof);
        header.left_out_hash = hash_of_signed(&all);
    }
    let encoded = check_hash(&header, fork)?;
    if version >= 3 {
        let mut wanted = Vec::new();
        for item in list(Some(&parameters[1]), "expectedBlobVersionedHashes")? {
            wanted.push(to_hash(item, "expectedBlobVersionedHashes")?);
        }
        check_blobs(fork, &transactions, &wanted)?;
    }
    let mut listed = Vec::new();
    if version == 6 {
        listed = list_of_bytes(Some(&parameters[4]), "inclusionListTransactions")?;
    }
    let mut withdrawals = None;
    if has_withdrawals {
        withdrawals = Some(paid.as_slice());
    }
    Ok(Payload {
        hash: header.hash,
        parent_hash: header.parent_hash,
        number: header.number,
        block: Arc::new(encode_block(&encoded, &transactions, withdrawals)),
        access_list,
        listed,
        combined_proof,
        made,
    })
}

/// Encodes a header that has to have the hash that is in it.
fn check_hash(header: &Header, fork: Fork) -> Result<Vec<u8>, PayloadError> {
    let encoded = header.encode(fork);
    if keccak256(&encoded) != header.hash {
        return Err(PayloadError::BlockHash);
    }
    Ok(encoded)
}

/// Which blocks the consensus layer has settled on. A hash of zeros stands for
/// no block yet.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Forkchoice {
    pub head: Hash,
    pub safe: Hash,
    pub finalized: Hash,
}

pub fn read_forkchoice(value: &Json) -> Result<Forkchoice, PayloadError> {
    Ok(Forkchoice {
        head: hash(value, "headBlockHash")?,
        safe: hash(value, "safeBlockHash")?,
        finalized: hash(value, "finalizedBlockHash")?,
    })
}

/// Whether a version of `engine_forkchoiceUpdated` can ask for blocks of a fork.
fn can_ask_for(version: u64, fork: Fork) -> bool {
    match fork {
        Fork::Paris => version == 1 || version == 2,
        Fork::Shanghai => version == 2,
        Fork::Cancun | Fork::Prague | Fork::Osaka => version == 3,
        Fork::Amsterdam => version == 4,
        Fork::Bogota | Fork::Bogota1 | Fork::Bogota9000 => version == 4 || version == 5,
        Fork::Bogota8288 | Fork::Bogota8288V2 => version == 4,
        _ => false,
    }
}

/// Reads what is wanted in the block after `parent`, as a version of
/// `engine_forkchoiceUpdated` from 1 to 5 says it.
pub fn read_attributes(
    config: &Config,
    version: u64,
    value: &Json,
    parent: &Header,
) -> Result<Attributes, PayloadError> {
    let timestamp = small(value, "timestamp")?;
    let prev_randao = hash(value, "prevRandao")?;
    let mut coinbase: Address = [0; 20];
    coinbase.copy_from_slice(&sized(value, "suggestedFeeRecipient", 20)?);
    let fork = match config.rules_at(timestamp) {
        Some(rules) => rules.fork,
        None => return Err(PayloadError::UnsupportedFork),
    };

    // Each field that this version has must be there, and no other.
    let has = |name: &str| member(value, name).is_some();
    if version >= 3 && !has("withdrawals") {
        return Err(PayloadError::Attributes("withdrawals"));
    }
    if has("parentBeaconBlockRoot") != (version >= 3) {
        return Err(PayloadError::Attributes("parentBeaconBlockRoot"));
    }
    if has("slotNumber") != (version >= 4) {
        return Err(PayloadError::Attributes("slotNumber"));
    }
    if has("targetGasLimit") != (version >= 4) {
        return Err(PayloadError::Attributes("targetGasLimit"));
    }
    if has("inclusionListTransactions") != (version >= 5) {
        return Err(PayloadError::Attributes("inclusionListTransactions"));
    }
    if !can_ask_for(version, fork) {
        return Err(PayloadError::UnsupportedFork);
    }
    if has("withdrawals") != (fork >= Fork::Shanghai) {
        return Err(PayloadError::Attributes("withdrawals"));
    }
    if timestamp <= parent.timestamp {
        return Err(PayloadError::Attributes("timestamp"));
    }

    let mut wanted = Attributes {
        timestamp,
        prev_randao,
        coinbase,
        withdrawals: Vec::new(),
        parent_beacon_root: [0; 32],
        slot_number: 0,
        gas_limit: parent.gas_limit,
        listed: Vec::new(),
    };
    if has("withdrawals") {
        wanted.withdrawals = withdrawals(member(value, "withdrawals"))?;
    }
    if version >= 3 {
        wanted.parent_beacon_root = hash(value, "parentBeaconBlockRoot")?;
    }
    if version >= 4 {
        wanted.slot_number = small(value, "slotNumber")?;
        wanted.gas_limit = small(value, "targetGasLimit")?;
    }
    if version >= 5 {
        let listed = member(value, "inclusionListTransactions");
        wanted.listed = list_of_bytes(listed, "inclusionListTransactions")
            .map_err(|_| PayloadError::Attributes("inclusionListTransactions"))?;
    }
    Ok(wanted)
}

/// The version of `engine_getPayload` that gives blocks of a fork.
pub fn gives(version: u64, fork: Fork) -> bool {
    match fork {
        Fork::Paris => version == 1 || version == 2,
        Fork::Shanghai => version == 2,
        Fork::Cancun => version == 3,
        Fork::Prague => version == 4,
        Fork::Osaka => version == 5,
        Fork::Amsterdam | Fork::Bogota | Fork::Bogota1 | Fork::Bogota9000 => version == 6,
        Fork::Bogota8288 | Fork::Bogota8288V2 => version == 8,
        _ => false,
    }
}

#[test]
fn gas_repricing_does_not_change_engine_versions() {
    for (fork, new, get) in [
        (Fork::Bogota9000, 6, 6),
        (Fork::Bogota8288, 7, 8),
        (Fork::Bogota8288V2, 7, 8),
    ] {
        assert!(can_ask_for(4, fork));
        assert_eq!(can_ask_for(5, fork), fork == Fork::Bogota9000);
        for version in 6..=8 {
            assert_eq!(is_for(version, fork), version == new);
            assert_eq!(gives(version, fork), version == get);
        }
    }
}
