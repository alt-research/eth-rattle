// Running a whole block and checking it against its header.

use evm::{Address, Block, EMPTY_CODE, Evm, Fork, Hash, Meter, NEW_SLOT_STATE, State};
use rlp::Reader;
use trie::{Nodes, ordered_root};
use u256::U256;

use hashes::keccak256;

use crate::config::{Config, Rules};
use crate::error::{Error, TransactionError};
use crate::execute::{Usage, execute_transaction};
use crate::header::Header;
use crate::receipt::logs_bloom;
use crate::requests::{add_deposits, requests_hash};
use crate::transaction::Transaction;

/// EIP-7934's limit.
const MAX_BLOCK_SIZE: usize = 8 << 20;
/// How many earlier blocks a contract can ask about.
const KNOWN_HASHES: usize = 256;
const GWEI: u64 = 1_000_000_000;

/// How much of the block's gas limit each item of its access list takes.
const ACCESS_LIST_ITEM_GAS: u64 = 2000;

const SYSTEM_GAS: u64 = 30_000_000;
/// For as many new slots as a block can have requests of one kind.
const SYSTEM_STATE_GAS: u64 = 16 * NEW_SLOT_STATE;
const SYSTEM_ADDRESS: Address = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xfe,
];
/// EIP-4788.
const BEACON_ROOTS: Address = [
    0x00, 0x0f, 0x3d, 0xf6, 0xd7, 0x32, 0x80, 0x7e, 0xf1, 0x31, 0x9f, 0xb7, 0xb8, 0xbb, 0x85, 0x22,
    0xd0, 0xbe, 0xac, 0x02,
];
/// EIP-2935.
const HISTORY: Address = [
    0x00, 0x00, 0xf9, 0x08, 0x27, 0xf1, 0xc5, 0x3a, 0x10, 0xcb, 0x7a, 0x02, 0x33, 0x5b, 0x17, 0x53,
    0x20, 0x00, 0x29, 0x35,
];
/// EIP-7002.
const WITHDRAWAL_REQUESTS: Address = [
    0x00, 0x00, 0x09, 0x61, 0xef, 0x48, 0x0e, 0xb5, 0x5e, 0x80, 0xd1, 0x9a, 0xd8, 0x35, 0x79, 0xa6,
    0x4c, 0x00, 0x70, 0x02,
];
/// EIP-7251.
const CONSOLIDATION_REQUESTS: Address = [
    0x00, 0x00, 0xbb, 0xdd, 0xc7, 0xce, 0x48, 0x86, 0x42, 0xfb, 0x57, 0x9f, 0x8b, 0x00, 0xf3, 0xa5,
    0x90, 0x00, 0x72, 0x51,
];
/// EIP-8282.
const BUILDER_DEPOSITS: Address = [
    0x00, 0x00, 0xbf, 0xf4, 0x69, 0x84, 0xe3, 0x72, 0x56, 0x91, 0xfa, 0x54, 0x0a, 0x8c, 0x75, 0x89,
    0x30, 0x0d, 0x82, 0x82,
];
const BUILDER_EXITS: Address = [
    0x00, 0x00, 0x64, 0xd6, 0x78, 0x50, 0x5a, 0xd4, 0x8f, 0x8c, 0xcb, 0x09, 0x3b, 0xc6, 0x56, 0x13,
    0x80, 0x0e, 0x82, 0x82,
];
/// EIP-8483, by which validators and builders get keys that quantum computers
/// can't break.
const VALIDATOR_KEYS: Address = [
    0x00, 0x00, 0xa0, 0x87, 0xe1, 0x82, 0x01, 0xad, 0xfa, 0xb5, 0xf0, 0x3b, 0x33, 0xcb, 0x57, 0x1f,
    0x7e, 0x15, 0x83, 0x44,
];
const BUILDER_KEYS: Address = [
    0x00, 0x00, 0x1d, 0x22, 0x5e, 0x8c, 0x11, 0x48, 0xb8, 0xf9, 0xc4, 0x12, 0xa5, 0x14, 0x72, 0x7f,
    0x98, 0x08, 0xee, 0x20,
];

/// A block that has been run, or the first one, with the state after it.
#[derive(Clone, Debug)]
pub struct Head {
    pub header: Header,
    /// The hashes of this block and those before it, with their numbers, from
    /// the newest on.
    pub hashes: Vec<(u64, Hash)>,
    pub state: State,
}

impl Head {
    /// Starts a chain from a header and the state that it stands for.
    pub fn new(header: Header, state: State) -> Head {
        let hashes = vec![(header.number, header.hash)];
        Head {
            header,
            hashes,
            state,
        }
    }

    /// Starts from a block of which only a part of the state is known, as nodes
    /// of its tries. `headers` ends with that block's header, after those of
    /// blocks before it without a gap, or else this gives nothing.
    pub fn from_witness(
        mut headers: Vec<Header>,
        known: Vec<Vec<u8>>,
        codes: Vec<Vec<u8>>,
    ) -> Option<Head> {
        let header = headers.pop()?;
        let mut hashes = vec![(header.number, header.hash)];
        let mut parent = header.parent_hash;
        while let Some(older) = headers.pop() {
            if older.hash != parent {
                return None;
            }
            hashes.push((older.number, older.hash));
            parent = older.parent_hash;
        }
        let mut nodes = Nodes::new();
        for node in known {
            nodes.add(node);
        }
        let state = State::at_root(header.state_root, nodes, codes);
        Some(Head {
            header,
            hashes,
            state,
        })
    }
}

/// The parts of an encoded block.
struct Parts<'a> {
    header: &'a [u8],
    /// Each as the trie of transactions has it.
    transactions: Vec<&'a [u8]>,
    has_ommers: bool,
    withdrawals: Option<Vec<&'a [u8]>>,
}

fn split(block: &[u8]) -> Result<Parts<'_>, Error> {
    let mut reader = Reader::of_list(block)?;
    let header = reader.raw()?;
    let mut items = reader.list()?;
    let mut transactions = Vec::new();
    while !items.is_empty() {
        if items.next_is_list() {
            transactions.push(items.raw()?);
            continue;
        }
        // Only the newer types are wrapped in a string. One of type 0 would
        // have the same root either way, so it has to be refused here.
        let wrapped = items.bytes()?;
        if !wrapped.is_empty() && wrapped[0] >= 0xc0 {
            let index = transactions.len();
            return Err(Error::Transaction(index, TransactionError::Type));
        }
        transactions.push(wrapped);
    }
    let has_ommers = !reader.list()?.is_empty();
    let mut withdrawals = None;
    if !reader.is_empty() {
        let mut items = reader.list()?;
        let mut all = Vec::new();
        while !items.is_empty() {
            all.push(items.raw()?);
        }
        withdrawals = Some(all);
    }
    reader.finish()?;
    Ok(Parts {
        header,
        transactions,
        has_ommers,
        withdrawals,
    })
}

/// Calls a contract on behalf of the protocol. Returns its output, if it has
/// code and doesn't fail.
fn system_call(
    state: &mut State,
    block: &Block,
    rules: &Rules,
    contract: &Address,
    input: &[u8],
) -> Option<Vec<u8>> {
    if state.code_of(contract) == EMPTY_CODE {
        state.finish_transaction(rules.fork);
        return None;
    }
    let environment = evm::Transaction {
        origin: SYSTEM_ADDRESS,
        gas_price: block.base_fee,
        blob_hashes: Vec::new(),
    };
    let gas = if rules.fork < Fork::Amsterdam {
        Meter::new(SYSTEM_GAS, 0)
    } else {
        Meter::new(SYSTEM_GAS, SYSTEM_STATE_GAS)
    };
    let outcome = Evm {
        state,
        block,
        transaction: &environment,
        fork: rules.fork,
        frames: None,
    }
    .call(
        SYSTEM_ADDRESS,
        *contract,
        u256::ZERO,
        input.to_vec(),
        gas,
        false,
    );
    state.finish_transaction(rules.fork);
    match outcome {
        Ok(outcome) if outcome.success => Some(outcome.output),
        _ => None,
    }
}

/// Pays out a withdrawal from the consensus layer.
fn withdraw(state: &mut State, raw: &[u8]) -> Result<(), Error> {
    let mut reader = Reader::of_list(raw)?;
    // Its index and the validator's don't matter here.
    reader.u64()?;
    reader.u64()?;
    let address = reader.address()?;
    let amount = reader.u64()?;
    reader.finish()?;
    let amount = U256::from_u128(amount as u128 * GWEI as u128);
    state.add_balance(&address, &amount);
    Ok(())
}

fn to_vectors(items: &[&[u8]]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for item in items {
        out.push(item.to_vec());
    }
    out
}

/// Asks the contracts for their requests, after all transactions have run.
fn collect_requests(
    state: &mut State,
    block: &Block,
    rules: &Rules,
    deposits: Vec<u8>,
) -> Result<Hash, Error> {
    let mut requests = vec![deposits];
    for (kind, first, contract) in [
        (1, Fork::Prague, WITHDRAWAL_REQUESTS),
        (2, Fork::Prague, CONSOLIDATION_REQUESTS),
        (3, Fork::Amsterdam, BUILDER_DEPOSITS),
        (4, Fork::Amsterdam, BUILDER_EXITS),
        (5, Fork::Bogota, VALIDATOR_KEYS),
        (6, Fork::Bogota, BUILDER_KEYS),
    ] {
        if rules.fork < first {
            continue;
        }
        let output =
            system_call(state, block, rules, &contract, &[]).ok_or(Error::SystemContract)?;
        let mut request = vec![kind];
        request.extend_from_slice(&output);
        requests.push(request);
    }
    Ok(requests_hash(&requests))
}

/// Runs an encoded block on top of `parent`, and checks everything that its
/// header says about it.
pub fn execute_block(config: &Config, parent: &Head, bytes: &[u8]) -> Result<Head, Error> {
    let mut next = parent.clone();
    next.advance(config, bytes)?;
    Ok(next)
}

impl Head {
    /// The same without a copy of the parent, which this takes the place of. If
    /// the block isn't valid, nothing changes.
    pub fn advance(&mut self, config: &Config, bytes: &[u8]) -> Result<(), Error> {
        let result = run_block(config, &self.header, &self.hashes, &mut self.state, bytes);
        // If the state isn't known well enough, the block is neither valid nor
        // not.
        let problem = self.state.problem();
        let header = match (problem, result) {
            (None, Ok(header)) => header,
            (problem, result) => {
                self.state.go_to(self.header.state_root);
                return match (problem, result) {
                    (Some(problem), _) => Err(Error::Unknown(problem)),
                    (None, Err(error)) => Err(error),
                    (None, Ok(_)) => Err(Error::StateRoot),
                };
            }
        };
        self.hashes.insert(0, (header.number, header.hash));
        self.hashes.truncate(KNOWN_HASHES);
        self.header = header;
        Ok(())
    }
}

fn run_block(
    config: &Config,
    parent: &Header,
    hashes: &[(u64, Hash)],
    state: &mut State,
    bytes: &[u8],
) -> Result<Header, Error> {
    let parts = split(bytes)?;
    let (header, rules) = Header::decode(parts.header, config)?;
    if rules.fork >= Fork::Osaka && bytes.len() > MAX_BLOCK_SIZE {
        return Err(Error::BlockTooLarge);
    }
    header.validate(parent, &rules)?;
    if parts.has_ommers {
        return Err(Error::ProofOfWork);
    }
    if parts.withdrawals.is_some() != (rules.fork >= Fork::Shanghai) {
        return Err(Error::WithdrawalsRoot);
    }

    let block = Block {
        chain_id: config.chain_id,
        number: header.number,
        timestamp: header.timestamp,
        coinbase: header.coinbase,
        gas_limit: header.gas_limit,
        base_fee: header.base_fee,
        prev_randao: header.prev_randao,
        blob_base_fee: rules.blob_base_fee(header.excess_blob_gas),
        slot_number: header.slot_number,
        hashes: hashes.to_vec(),
    };
    if rules.fork >= Fork::Amsterdam {
        state.start_accesses();
    }
    // These two may be missing or fail.
    if rules.fork >= Fork::Cancun {
        let root = header.parent_beacon_root;
        system_call(state, &block, &rules, &BEACON_ROOTS, &root);
    }
    if rules.fork >= Fork::Prague {
        let hash = header.parent_hash;
        system_call(state, &block, &rules, &HISTORY, &hash);
    }
    state.end_part();

    let mut used = Usage::default();
    let mut receipts = Vec::new();
    let mut bloom = vec![0u8; 256];
    let mut deposits = vec![0u8];
    for (index, raw) in parts.transactions.iter().enumerate() {
        let fail = |error: TransactionError| Error::Transaction(index, error);
        let transaction = Transaction::decode(raw).map_err(fail)?;
        let receipt =
            execute_transaction(state, &block, &rules, &transaction, &mut used).map_err(fail)?;
        logs_bloom(&mut bloom, &receipt.logs);
        if rules.fork >= Fork::Prague {
            add_deposits(&mut deposits, &config.deposit_contract, &receipt.logs)?;
        }
        receipts.push(receipt.encode());
        state.end_part();
    }
    if let Some(withdrawals) = &parts.withdrawals {
        for raw in withdrawals {
            withdraw(state, raw)?;
        }
        state.finish_transaction(rules.fork);
        if ordered_root(to_vectors(withdrawals)) != header.withdrawals_root {
            return Err(Error::WithdrawalsRoot);
        }
    }
    if rules.fork >= Fork::Prague
        && collect_requests(state, &block, &rules, deposits)? != header.requests_hash
    {
        return Err(Error::RequestsHash);
    }
    if rules.fork >= Fork::Amsterdam {
        state.end_part();
        let accesses = state.take_accesses();
        if accesses.count() > header.gas_limit / ACCESS_LIST_ITEM_GAS {
            return Err(Error::AccessListSize);
        }
        if keccak256(&accesses.encode()) != header.access_list_hash {
            return Err(Error::AccessListHash);
        }
    }

    if used.in_header() != header.gas_used {
        return Err(Error::GasUsed);
    }
    if used.blob_gas != header.blob_gas_used {
        return Err(Error::BlobGasUsed);
    }
    if ordered_root(to_vectors(&parts.transactions)) != header.transactions_root {
        return Err(Error::TransactionsRoot);
    }
    if ordered_root(receipts) != header.receipts_root {
        return Err(Error::ReceiptsRoot);
    }
    if bloom != header.logs_bloom {
        return Err(Error::LogsBloom);
    }
    match state.commit() {
        Ok(root) if root == header.state_root => Ok(header),
        Ok(_) => Err(Error::StateRoot),
        Err(problem) => Err(Error::Unknown(problem)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An empty list stands for the header and for the transaction.
    #[test]
    fn refuses_a_wrapped_transaction_of_type_0() {
        assert!(split(&[0xc4, 0xc0, 0xc1, 0xc0, 0xc0]).is_ok());
        match split(&[0xc5, 0xc0, 0xc2, 0x81, 0xc0, 0xc0]) {
            Err(Error::Transaction(0, TransactionError::Type)) => {}
            _ => panic!("it isn't refused"),
        }
    }
}
