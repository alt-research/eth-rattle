// Running a whole block and checking it against its header.

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::time::{Duration, Instant};

use evm::{
    Accesses, Address, Block, EMPTY_CODE, Evm, Fork, Hash, Log, Meter, NEW_SLOT_STATE, State, Uses,
};
use evm::{Brake, Stop};
use evm::{Unknown, Witness};
use rlp::{Reader, RlpError, put_bytes, put_list, size_of_bytes, size_of_list, start_list};
use threads::{AtEnd, Crew, beside, processors};
use trie::{Nodes, TrieError, ordered_root};
use u256::U256;

use hashes::keccak256;

use crate::ahead::Incoming;
use crate::changes::{Changes, change_accounts, change_block};
use crate::config::{Config, Rules};
use crate::dao::take_from_dao;
use crate::error::{Error, TransactionError};
use crate::execute::{
    Limits, Trial, Usage, check_block_room, execute_transaction, try_transaction,
};
use crate::expected::{Expected, Next};
use crate::header::Header;
use crate::listed::{has_room, missing, read_listed, shortest};
use crate::ommers::{MAX_AGE, Ommer, Past, check_ommers, pay_miners};
use crate::ready::{Ready, own_reads};
use crate::receipt::{Prepared, Receipt};
use crate::requests::{add_deposits, requests_hash};
use crate::seen::Seen;
use crate::together::{
    Finished, Helpers, Turns, run_together, start_listing, start_together, threads_for,
    threads_with_signatures, warmers,
};
use crate::transaction::{Transaction, find_signers};

/// EIP-7934's limit.
const MAX_BLOCK_SIZE: usize = 8 << 20;
/// How many earlier blocks a contract can ask about, and one more for a call in
/// the newest block itself.
const KNOWN_HASHES: usize = 257;
/// How often a block waits for a transaction that runs ahead, only to have to run it again.
/// Its transactions may all depend on each other.
const MOST_WASTED: usize = 4;
/// After the block had no use for so many more results than it took, no transaction runs ahead
/// twice.
const MOST_REFUSED: usize = 16;
/// With fewer transactions, another thread for their root would cost more than it saves.
const FEWEST_BESIDE: usize = 16;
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
pub(crate) const BEACON_ROOTS: Address = [
    0x00, 0x0f, 0x3d, 0xf6, 0xd7, 0x32, 0x80, 0x7e, 0xf1, 0x31, 0x9f, 0xb7, 0xb8, 0xbb, 0x85, 0x22,
    0xd0, 0xbe, 0xac, 0x02,
];
/// EIP-2935.
pub(crate) const HISTORY: Address = [
    0x00, 0x00, 0xf9, 0x08, 0x27, 0xf1, 0xc5, 0x3a, 0x10, 0xcb, 0x7a, 0x02, 0x33, 0x5b, 0x17, 0x53,
    0x20, 0x00, 0x29, 0x35,
];
/// How many slots the last two have for the blocks before.
pub(crate) const BEACON_ROOTS_KEPT: u64 = 8191;
pub(crate) const HASHES_KEPT: u64 = 8191;
/// EIP-7002.
pub(crate) const WITHDRAWAL_REQUESTS: Address = [
    0x00, 0x00, 0x09, 0x61, 0xef, 0x48, 0x0e, 0xb5, 0x5e, 0x80, 0xd1, 0x9a, 0xd8, 0x35, 0x79, 0xa6,
    0x4c, 0x00, 0x70, 0x02,
];
/// EIP-7251.
pub(crate) const CONSOLIDATION_REQUESTS: Address = [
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
/// How many more items there can be since hegota-devnet-1, for the contracts of
/// the protocol.
const ACCESS_LIST_SYSTEM_ITEMS: u64 = 12000;

/// EIP-8483, by which validators and builders get keys that quantum computers
/// can't break. These two are the contracts on hegota-devnet-0.
pub const VALIDATOR_KEYS_0: Address = [
    0x00, 0x00, 0xa0, 0x87, 0xe1, 0x82, 0x01, 0xad, 0xfa, 0xb5, 0xf0, 0x3b, 0x33, 0xcb, 0x57, 0x1f,
    0x7e, 0x15, 0x83, 0x44,
];
pub const BUILDER_KEYS_0: Address = [
    0x00, 0x00, 0x1d, 0x22, 0x5e, 0x8c, 0x11, 0x48, 0xb8, 0xf9, 0xc4, 0x12, 0xa5, 0x14, 0x72, 0x7f,
    0x98, 0x08, 0xee, 0x20,
];
/// The same on hegota-devnet-1.
pub const VALIDATOR_KEYS: Address = [
    0x88, 0x74, 0xc9, 0x3c, 0x00, 0x29, 0x41, 0x37, 0xfc, 0x7f, 0x76, 0x08, 0x90, 0x58, 0xd1, 0xcd,
    0xf4, 0x0a, 0x84, 0x83,
];
pub const BUILDER_KEYS: Address = [
    0xb0, 0x2e, 0x5e, 0x35, 0x2e, 0x1a, 0xbb, 0xd1, 0x4e, 0xbb, 0x69, 0x68, 0x11, 0x0c, 0xac, 0x90,
    0x27, 0x0b, 0x84, 0x83,
];

/// The contracts of the protocol in a block with these rules, by the names that
/// EIP-7910 gives them.
pub fn system_contracts(config: &Config, rules: &Rules) -> Vec<(&'static str, Address)> {
    let mut out = Vec::new();
    if rules.fork >= Fork::Cancun {
        out.push(("BEACON_ROOTS_ADDRESS", BEACON_ROOTS));
    }
    if rules.fork >= Fork::Prague {
        out.extend_from_slice(&[
            (
                "CONSOLIDATION_REQUEST_PREDEPLOY_ADDRESS",
                CONSOLIDATION_REQUESTS,
            ),
            ("DEPOSIT_CONTRACT_ADDRESS", config.deposit_contract),
            ("HISTORY_STORAGE_ADDRESS", HISTORY),
            ("WITHDRAWAL_REQUEST_PREDEPLOY_ADDRESS", WITHDRAWAL_REQUESTS),
        ]);
    }
    if rules.fork >= Fork::Amsterdam {
        out.push(("BUILDER_DEPOSIT_CONTRACT_ADDRESS", BUILDER_DEPOSITS));
        out.push(("BUILDER_EXIT_CONTRACT_ADDRESS", BUILDER_EXITS));
    }
    if rules.fork >= Fork::Bogota {
        let (validators, builders) = if rules.fork >= Fork::Bogota1 {
            (VALIDATOR_KEYS, BUILDER_KEYS)
        } else {
            (VALIDATOR_KEYS_0, BUILDER_KEYS_0)
        };
        out.push((
            "BUILDER_PQ_REGISTRATION_REQUEST_PREDEPLOY_ADDRESS",
            builders,
        ));
        out.push((
            "VALIDATOR_PQ_REGISTRATION_REQUEST_PREDEPLOY_ADDRESS",
            validators,
        ));
    }
    out
}

/// A block that has been run, or the first one, with the state after it.
#[derive(Clone, Debug)]
pub struct Head {
    pub header: Header,
    /// The hashes of this block and those before it, with their numbers, from
    /// the newest on.
    pub hashes: Vec<(u64, Hash)>,
    pub state: State,
    /// What blocks before the merge have to know about the chain.
    pub past: Past,
    /// Threads that run blocks by their lists. Copies share them.
    pub crew: Arc<Crew>,
    /// The transactions that wait. Copies share them too.
    pub seen: Arc<Seen>,
    pub next: Next,
}

impl Head {
    /// Starts a chain from a header and the state that it stands for.
    pub fn new(header: Header, state: State) -> Head {
        let hashes = vec![(header.number, header.hash)];
        let past = Past::starting_with(&header);
        Head {
            header,
            hashes,
            state,
            past,
            crew: Arc::default(),
            seen: Arc::default(),
            next: Next::default(),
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
        let mut past = Past::default();
        past.add_older(&header);
        let mut parent = header.parent_hash;
        while let Some(older) = headers.pop() {
            if older.hash != parent {
                return None;
            }
            hashes.push((older.number, older.hash));
            past.add_older(&older);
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
            past,
            crew: Arc::default(),
            seen: Arc::default(),
            next: Next::default(),
        })
    }
}

/// The parts of an encoded block.
pub struct Parts<'a> {
    pub header: &'a [u8],
    /// Each as the trie of transactions has it.
    pub transactions: Vec<&'a [u8]>,
    /// The whole list, encoded.
    ommers: &'a [u8],
    withdrawals: Option<Vec<&'a [u8]>>,
}

pub fn split(block: &[u8]) -> Result<Parts<'_>, Error> {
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
    let ommers = reader.raw()?;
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
        ommers,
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

/// Who gets how many Gwei. Its index and the validator's don't matter here.
pub(crate) fn read_withdrawal(raw: &[u8]) -> Result<(Address, u64), RlpError> {
    let mut reader = Reader::of_list(raw)?;
    reader.u64()?;
    reader.u64()?;
    let address = reader.address()?;
    let amount = reader.u64()?;
    reader.finish()?;
    Ok((address, amount))
}

fn withdraw(state: &mut State, raw: &[u8]) -> Result<(), Error> {
    let (address, amount) = read_withdrawal(raw)?;
    let amount = U256::from_u128(amount as u128 * GWEI as u128);
    state.add_balance(&address, &amount);
    Ok(())
}

/// Whether another thread makes the root of so many transactions or receipts. With two
/// processors, both are busy already.
fn has_beside(count: usize) -> bool {
    count >= FEWEST_BESIDE && processors() >= 4
}

pub(crate) fn to_vectors(items: &[&[u8]]) -> Vec<Vec<u8>> {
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
) -> Result<Vec<Vec<u8>>, Error> {
    let mut requests = vec![deposits];
    let (validator_keys, builder_keys) = if rules.fork >= Fork::Bogota1 {
        (VALIDATOR_KEYS, BUILDER_KEYS)
    } else {
        (VALIDATOR_KEYS_0, BUILDER_KEYS_0)
    };
    for (kind, first, contract) in [
        (1, Fork::Prague, WITHDRAWAL_REQUESTS),
        (2, Fork::Prague, CONSOLIDATION_REQUESTS),
        (3, Fork::Amsterdam, BUILDER_DEPOSITS),
        (4, Fork::Amsterdam, BUILDER_EXITS),
        (5, Fork::Bogota, validator_keys),
        (6, Fork::Bogota, builder_keys),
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
    Ok(requests)
}

/// What a block leaves besides its state. Its header has only their hashes.
#[derive(Clone, Debug)]
pub struct Traces {
    /// Encoded.
    pub receipts: Arc<Vec<Vec<u8>>>,
    /// Who has sent each transaction, one address after another.
    pub senders: Arc<Vec<u8>>,
    /// Empty before Amsterdam.
    pub access_list: Arc<Vec<u8>>,
    /// Whether the block has all transactions that the consensus layer has listed, except
    /// for those that couldn't come after its last one (EIP-7805).
    pub has_listed: bool,
}

/// What can come with a block.
#[derive(Clone, Copy, Default)]
pub struct Extras<'a> {
    /// The transactions that the consensus layer wants to see in there.
    pub listed: &'a [Vec<u8>],
    /// What the block is said to read and change, if that is known. With this, its
    /// transactions can run at the same time.
    pub access_list: &'a [u8],
    /// How many threads to use then at least, even if the block isn't worth so many.
    pub threads: usize,
    /// What somebody has made of the block already.
    pub made: Option<&'a Made>,
}

/// What whoever has a block has made of it and of its access list, so that nobody has to do
/// that again.
#[derive(Clone, Debug, Default)]
pub struct Made {
    /// The root of its transactions.
    pub transactions_root: Option<Hash>,
    pub access_list_hash: Option<Hash>,
    /// The access list, decoded.
    pub list: Option<Arc<Accesses>>,
    /// The transactions, of which some may have been read.
    pub transactions: Option<Arc<Incoming>>,
}

/// Runs an encoded block on top of `parent`, and checks everything that its
/// header says about it.
pub fn execute_block(config: &Config, parent: &Head, bytes: &[u8]) -> Result<Head, Error> {
    let mut next = parent.clone();
    next.advance(config, bytes, Extras::default())?;
    Ok(next)
}

/// Whether a witness has the headers of enough blocks. The last that came, and the oldest,
/// is `header`.
pub fn has_enough_headers(witness: &Witness, header: &Header) -> bool {
    // Uncles need more blocks than the parent.
    let has_ommers = header.difficulty.is_zero() || witness.headers.len() as u64 > MAX_AGE;
    has_ommers && witness.oldest.is_none_or(|oldest| header.number <= oldest)
}

impl Head {
    /// The same without a copy of the parent, which this takes the place of. If
    /// the block isn't valid, nothing changes.
    pub fn advance(
        &mut self,
        config: &Config,
        bytes: &[u8],
        extras: Extras<'_>,
    ) -> Result<Traces, Error> {
        let Some(flat) = self.state.flat() else {
            let result = self.advance_once(config, bytes, extras, false);
            if self.state.has_disk() || !matches!(result, Err(Error::Unknown(_))) {
                return result;
            }
            // A witness lacks a code that the block's own transactions bring, even if some account
            // had it already. If nobody has it any more after its transaction, those that ran
            // ahead don't say so. One after another, each knows all that came before.
            return self.advance_once(config, bytes, extras, true);
        };
        self.state.lead_flat();
        let error = match self.advance_once(config, bytes, extras, false) {
            Ok(traces) => {
                self.state.publish();
                return Ok(traces);
            }
            Err(error) => error,
        };
        // Only the tries say for sure that a block isn't valid.
        self.state.set_flat(None);
        let result = self.advance_once(config, bytes, extras, false);
        if result.is_ok() {
            flat.turn_off(&format!("only with it, a block had an error: {error:?}"));
        } else {
            self.state.set_flat(Some(flat));
        }
        result
    }

    /// With `is_alone`, no other thread runs any of the transactions.
    fn advance_once(
        &mut self,
        config: &Config,
        bytes: &[u8],
        extras: Extras<'_>,
        is_alone: bool,
    ) -> Result<Traces, Error> {
        if self.next.helpers.is_some() || self.next.ready.is_some() {
            self.settle();
        }
        let result = run_block(config, self, bytes, extras, is_alone);
        self.expect_nothing();
        // If the state isn't known well enough, the block is neither valid nor
        // not.
        let problem = self.state.problem();
        let (header, ommers, traces) = match (problem, result) {
            (None, Ok(done)) => done,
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
        self.past.add(&header, &ommers);
        self.next.gap = header.timestamp.wrapping_sub(self.header.timestamp);
        self.header = header;
        Ok(traces)
    }

    /// Lets the crew begin with what it can do for the next block, if this is its access
    /// list. Until that block has come, or `expect_nothing`, nobody may change the state.
    pub fn expect(&mut self, list: &Arc<Accesses>) {
        self.expect_nothing();
        self.state.go_to(self.header.state_root);
        self.state.lead_flat();
        if self.state.takes_plan() {
            self.next.expected = Expected::start(&self.crew, &mut self.state, list).ok();
        }
    }

    /// Waits until no thread has anything of the last block, and tidies up after it. A block that
    /// comes at once does that itself, so this is best when there is time.
    pub fn settle(&mut self) {
        if let Some(helpers) = self.next.helpers.take() {
            helpers.end_and_leave(&self.crew);
        }
        if let Some(ready) = &mut self.next.ready {
            ready.end();
        }
        self.state.settle();
    }

    /// Lets the crew read what the next block itself is going to need, unless it has. This is
    /// for when nobody waits, after `settle`.
    pub fn prepare(&mut self) {
        let root = self.header.state_root;
        let is_ready = self
            .next
            .ready
            .as_ref()
            .is_some_and(|ready| ready.is_of(&root));
        if is_ready || !self.state.has_disk() || self.next.expected.is_some() {
            return;
        }
        self.state.go_to(root);
        self.next.ready = Ready::start(&self.crew, &mut self.state, &self.header, self.next.gap);
    }

    /// Ends what `expect` has begun, if no block has come that needs it.
    pub fn expect_nothing(&mut self) {
        if let Some(expected) = self.next.expected.take() {
            expected.end();
        }
    }

    /// Runs the block after this one, and returns what somebody needs to do the same who
    /// doesn't have the state. Nothing changes here.
    pub fn witness(&mut self, config: &Config, bytes: &[u8]) -> Result<Witness, Error> {
        self.state.start_trial();
        self.state.start_witness();
        let result = run_block(config, self, bytes, Extras::default(), false);
        self.settle();
        let problem = self.state.problem();
        let witness = self.state.take_witness();
        self.state.end_trial(self.header.state_root);
        match problem {
            Some(problem) => Err(Error::Unknown(problem)),
            None => result.and(witness.map_err(|error| Error::Unknown(Unknown::Trie(error)))),
        }
    }

    /// The same block for another thread, which can try transactions after it while this one
    /// goes on, but can't run blocks.
    pub fn share(&mut self) -> Result<Head, String> {
        self.state.go_to(self.header.state_root);
        let mut state = self.state.share()?;
        state.keep_all_codes();
        Ok(Head {
            header: self.header.clone(),
            hashes: self.hashes.clone(),
            state,
            past: Past::starting_with(&self.header),
            crew: Arc::clone(&self.crew),
            seen: Arc::clone(&self.seen),
            next: Next::default(),
        })
    }

    /// What `share` has given, for one more thread. Nobody may have used it.
    pub fn lend(&self) -> Head {
        let mut state = self.state.lend();
        state.keep_all_codes();
        Head {
            header: self.header.clone(),
            hashes: self.hashes.clone(),
            state,
            past: self.past.clone(),
            crew: Arc::clone(&self.crew),
            seen: Arc::clone(&self.seen),
            next: Next::default(),
        }
    }

    /// Finds out what a transaction would do that nobody has signed, on the state
    /// after this block and with this block's number and time, as far as `changes`
    /// doesn't say otherwise. The state stays where it is.
    pub fn attempt(
        &mut self,
        config: &Config,
        changes: &Changes,
        transaction: &Transaction,
        limits: Limits,
    ) -> Result<Trial, Error> {
        let result = self.try_changed(config, changes, transaction, limits);
        let problem = self.state.problem();
        self.state.go_to(self.header.state_root);
        match problem {
            Some(problem) => Err(Error::Unknown(problem)),
            None => result,
        }
    }

    /// The same, and adds what the call uses of the state.
    pub fn find_uses(
        &mut self,
        config: &Config,
        changes: &Changes,
        transaction: &Transaction,
        uses: &mut Uses,
    ) -> Result<Trial, Error> {
        self.state.start_uses();
        let result = self.try_changed(config, changes, transaction, Limits::default());
        let found = self.state.take_uses();
        uses.addresses.extend(found.addresses);
        uses.slots.extend(found.slots);
        let problem = self.state.problem();
        self.state.go_to(self.header.state_root);
        match problem {
            Some(problem) => Err(Error::Unknown(problem)),
            None => result,
        }
    }

    pub(crate) fn try_changed(
        &mut self,
        config: &Config,
        changes: &Changes,
        transaction: &Transaction,
        limits: Limits,
    ) -> Result<Trial, Error> {
        let rules = changes
            .block
            .rules(config, &self.header)
            .ok_or(Error::UnknownFork)?;
        // A block doesn't know its own hash.
        let older = if self.hashes.is_empty() {
            &[]
        } else {
            &self.hashes[1..]
        };
        let mut block = block_values(config, &self.header, &rules, older);
        block.has_all_hashes = true;
        change_block(&mut block, &rules, &changes.block);
        if transaction.max_fee.is_zero() && !limits.is_signed {
            block.base_fee = u256::ZERO;
        }
        // Without blobs, the call can ask what they would cost.
        let has_blobs = !transaction.blob_hashes.is_empty();
        if transaction.max_blob_fee.is_zero() && has_blobs && !limits.is_signed {
            block.blob_base_fee = u256::ZERO;
        }
        let state = &mut self.state;
        change_accounts(state, rules.fork, &changes.accounts).map_err(Error::Change)?;
        let mut used = Usage::default();
        try_transaction(state, &block, &rules, transaction, limits, &mut used)
            .map(|(_, trial)| trial)
            .map_err(|error| Error::Transaction(0, error))
    }
}

/// What contracts can ask about a block.
pub(crate) fn block_values(
    config: &Config,
    header: &Header,
    rules: &Rules,
    hashes: &[(u64, Hash)],
) -> Block {
    Block {
        chain_id: config.chain_id,
        number: header.number,
        timestamp: header.timestamp,
        coinbase: header.coinbase,
        gas_limit: header.gas_limit,
        base_fee: header.base_fee,
        prev_randao: if rules.fork < Fork::Paris {
            header.difficulty.to_be_bytes()
        } else {
            header.prev_randao
        },
        blob_base_fee: rules.blob_base_fee(header.excess_blob_gas),
        slot_number: header.slot_number,
        hashes: hashes.to_vec(),
        has_all_hashes: false,
    }
}

/// Runs the block after `head`, whose state then is the one after the block.
/// Returns its header and its uncles too.
fn run_block(
    config: &Config,
    head: &mut Head,
    bytes: &[u8],
    extras: Extras<'_>,
    is_alone: bool,
) -> Result<(Header, Vec<Ommer>, Traces), Error> {
    let Head {
        header: parent,
        hashes,
        state,
        past,
        crew,
        seen,
        next,
    } = head;
    let parts = split(bytes)?;
    let (header, rules) = Header::decode(parts.header, config)?;
    if rules.fork >= Fork::Osaka && bytes.len() > MAX_BLOCK_SIZE {
        return Err(Error::BlockTooLarge);
    }
    header.validate(parent, config, &rules)?;
    past.check_merge(config, parent, &rules)?;
    if keccak256(parts.ommers) != header.ommers_hash {
        return Err(Error::Ommers);
    }
    // Since the merge, the hash is always that of an empty list.
    let ommers = check_ommers(config, &header, past, parts.ommers)?;
    if parts.withdrawals.is_some() != (rules.fork >= Fork::Shanghai) {
        return Err(Error::WithdrawalsRoot);
    }

    let mut most_items = header.gas_limit / ACCESS_LIST_ITEM_GAS;
    if rules.fork >= Fork::Bogota1 {
        most_items += ACCESS_LIST_SYSTEM_ITEMS;
    }
    let raw = &parts.transactions;
    let mut threads = threads_for(raw.len(), header.gas_used);
    if threads < extras.threads {
        threads = extras.threads;
    }
    let made = extras.made.cloned().unwrap_or_default();
    let is_known = rules.fork >= Fork::Amsterdam
        && !extras.access_list.is_empty()
        && made
            .access_list_hash
            .unwrap_or_else(|| keccak256(extras.access_list))
            == header.access_list_hash;
    let goes_by_plan =
        is_known && !is_alone && (threads > 1 || state.has_disk()) && state.takes_plan();
    let (fork, most_gas) = (rules.fork, header.gas_limit);
    let transactions = made
        .transactions
        .filter(|made| made.are_for(raw, fork, most_gas))
        .unwrap_or_else(|| Arc::new(Incoming::new(raw, fork, most_gas, seen)));
    let mut warm = Vec::new();
    // Without a list, other threads run transactions ahead. What they do counts only if it
    // turns out that nothing before them matters to them.
    if !goes_by_plan {
        if !is_alone {
            let ready = next.ready.take();
            let slots = ready.and_then(|ready| ready.slots(&state.root()));
            warm = warmers(state, rules.fork, raw.len(), slots);
        }
        if warm.is_empty() {
            transactions.prepare_all();
        }
    }
    // `advance` ends this if nobody here does.
    let mut expected = &mut next.expected;
    // Until this has ended, nothing may return.
    let mut started = None;
    if goes_by_plan {
        // There is only one way to write the right list.
        let list = match made.list {
            Some(list) => list,
            None => match Accesses::decode(extras.access_list) {
                Ok(list) => Arc::new(list),
                Err(_) => return Err(Error::AccessListHash),
            },
        };
        if list.count() > most_items {
            return Err(Error::AccessListSize);
        }
        if !matches!(expected, Some(next) if next.is_for(&list, state.root())) {
            if let Some(other) = expected.take() {
                other.end();
            }
            match Expected::start(crew, state, &list) {
                Ok(next) => *expected = Some(next),
                Err(_) => return Err(Error::Unknown(Unknown::Trie(TrieError::Disk))),
            }
        }
        if let Some(expected) = expected {
            // What comes before and after the transactions reads some of it too.
            state.use_ahead(&expected.plan);
            started = Some(start_together(
                crew,
                expected,
                &transactions,
                block_values(config, &header, &rules, hashes),
                rules,
                threads_with_signatures(threads, raw.len()),
            ));
        }
    }
    let turns = Arc::new(Turns::new(if warm.is_empty() {
        0
    } else {
        transactions.len()
    }));
    let has_helpers = !warm.is_empty();
    state.notes_writes = has_helpers;
    if has_helpers {
        let block = block_values(config, &header, &rules, hashes);
        let helpers = Helpers::new(warm, &transactions, block, &rules, &turns);
        next.helpers = Some(helpers.start(crew));
        turns.read_first(own_reads(&header, &rules, parts.withdrawals.as_deref()));
    }
    let (ways, known) = (state.ways.clone(), state.known.clone());
    // The threads that read ahead for the root wait for more to read, and those that check proofs
    // for more of them, also if this ends early.
    let _over = AtEnd(|| {
        turns.end();
        if let Some(ways) = &ways {
            ways.end(false);
        }
        if let Some(known) = &known {
            known.end();
        }
    });
    let can_take = rules.fork < Fork::Amsterdam && state.takes_plan();
    let work = || {
        let mut run = Run::start(config, &header, rules, hashes, state);
        let is_done = match (&mut expected, &started) {
            (Some(expected), Some(started)) => {
                run_together(&mut run, state, &transactions, started, expected)?
            }
            _ => false,
        };
        if !is_done {
            let (mut wasted, mut taken, mut refused) = (0, 0, 0);
            let mut one_by_one = || -> Result<(), Error> {
                for index in 0..transactions.len() {
                    let fail = |error: TransactionError| Error::Transaction(index, error);
                    let (finished, has_waited) = turns.take(index, wasted < MOST_WASTED);
                    let transaction = transactions.get(index);
                    let transaction = transaction.as_ref().map_err(|error| fail(*error))?;
                    transactions.find_signers();
                    match finished {
                        Some(finished) if can_take && state.could_take(&finished.left) => {
                            taken += 1;
                            run.take(state, transaction, *finished).map_err(fail)?;
                        }
                        finished => {
                            wasted += has_waited as usize;
                            state.caller = state.slots.is_some().then(|| turns.caller(index));
                            run.add(state, transaction).map_err(fail)?;
                            turns.end_quest(index);
                            if finished.is_some() {
                                refused += 1;
                                if refused > taken + MOST_REFUSED {
                                    turns.run_once();
                                }
                            }
                            if has_helpers {
                                let left = finished.as_ref().map(|finished| &finished.left);
                                turns.correct(index, left, state);
                            }
                        }
                    }
                }
                Ok(())
            };
            let over = AtEnd(|| {
                turns.end();
                if let Some(known) = &known {
                    known.end();
                }
            });
            let result = one_by_one();
            drop(over);
            result?;
        }
        let left_out = shortest(&run, state, &missing(extras.listed, &parts.transactions));
        if rules.fork < Fork::Paris {
            pay_miners(state, rules.fork, &header, &ommers);
        }
        // The root of the receipts and what is left of the block don't depend on each other.
        let receipts = Arc::new(std::mem::take(&mut run.receipts));
        let listed = has_beside(receipts.len()).then(|| start_listing(crew, &receipts));
        let withdrawals = parts.withdrawals.unwrap_or_default();
        let known = expected.as_ref().filter(|_| goes_by_plan);
        let known = known.map(|expected| (expected.list.as_ref(), extras.access_list));
        let found = run.finish(config, state, &withdrawals, known)?;

        if rules.fork >= Fork::Shanghai
            && ordered_root(&to_vectors(&withdrawals)) != header.withdrawals_root
        {
            return Err(Error::WithdrawalsRoot);
        }
        if rules.fork >= Fork::Prague && requests_hash(&found.requests) != header.requests_hash {
            return Err(Error::RequestsHash);
        }
        if found.access_list_count > most_items {
            return Err(Error::AccessListSize);
        }
        if rules.fork >= Fork::Amsterdam {
            // The one that has come with the block has the right hash if it is known.
            let is_right = found.has_known
                || (!goes_by_plan && keccak256(&found.access_list) == header.access_list_hash);
            if !is_right {
                return Err(Error::AccessListHash);
            }
        }
        if found.used.in_header() != header.gas_used {
            return Err(Error::GasUsed);
        }
        if found.used.blob_gas != header.blob_gas_used {
            return Err(Error::BlobGasUsed);
        }
        let has_listed = match left_out {
            Some(size) => !has_room(&parts.transactions, &found, size),
            None => true,
        };
        let mut senders = Vec::with_capacity(20 * transactions.len());
        for index in 0..transactions.len() {
            if let Ok(transaction) = transactions.get(index) {
                senders.extend_from_slice(&transaction.sender);
            }
        }
        let traces = Traces {
            receipts,
            senders: Arc::new(senders),
            access_list: Arc::new(if rules.fork >= Fork::Amsterdam {
                found.access_list
            } else {
                Vec::new()
            }),
            has_listed,
        };
        let mut root = None;
        if has_helpers {
            // Nothing else changes the state now.
            state.end_walks();
            stop_sharing(state);
            let draft = turns.take_draft();
            state.set_crew(crew);
            root = Some(state.commit_from(draft.map(|draft| (draft, header.state_root))));
        }
        Ok((traces, found.bloom, listed, is_done, root))
    };
    // The root of the transactions depends on nothing else. If they are few, it comes later.
    let find_transactions = || ordered_root(&to_vectors(raw));
    let (transactions_root, result) = if made.transactions_root.is_some() {
        (made.transactions_root, work())
    } else if has_beside(raw.len()) {
        beside(find_transactions, work)
    } else {
        (None, work())
    };
    stop_sharing(state);
    if let Some(started) = started {
        started.end();
    }
    let (traces, bloom, listed, went_by_plan, root) = result?;
    if transactions_root.unwrap_or_else(find_transactions) != header.transactions_root {
        return Err(Error::TransactionsRoot);
    }
    let root = match (root, expected.take()) {
        (Some(root), _) => root,
        (None, Some(expected)) if went_by_plan => {
            let (list, plan) = (Arc::clone(&expected.list), Arc::clone(&expected.plan));
            let early = expected.finish(state);
            state.commit_list(
                &list,
                &plan,
                early.filter(|root| *root == header.state_root),
            )
        }
        (None, other) => {
            if let Some(expected) = other {
                expected.end();
            }
            state.commit()
        }
    };
    let receipts_root = listed.and_then(|listed| listed.end());
    if receipts_root.unwrap_or_else(|| ordered_root(&traces.receipts)) != header.receipts_root {
        return Err(Error::ReceiptsRoot);
    }
    if bloom != header.logs_bloom {
        return Err(Error::LogsBloom);
    }
    match root {
        Ok(root) if root == header.state_root => Ok((header, ommers, traces)),
        Ok(_) => Err(Error::StateRoot),
        Err(problem) => Err(Error::Unknown(problem)),
    }
}

/// Takes what others have read, and nothing more from them.
fn stop_sharing(state: &mut State) {
    state.known = None;
    state.slots = None;
    state.caller = None;
    state.notes_writes = false;
    state.end_ways();
}

/// What running a block gives, besides its state.
pub(crate) struct Results {
    pub used: Usage,
    /// Encoded.
    pub receipts: Vec<Vec<u8>>,
    pub bloom: Vec<u8>,
    pub requests: Vec<Vec<u8>>,
    pub access_list: Vec<u8>,
    access_list_count: u64,
    /// Whether that is the list that was known before.
    has_known: bool,
}

/// A block that is being run.
pub struct Run {
    pub block: Block,
    pub rules: Rules,
    pub used: Usage,
    receipts: Vec<Vec<u8>>,
    bloom: Vec<u8>,
    logs: Vec<Log>,
}

impl Run {
    /// Does what comes before the transactions. Of the header, this takes only
    /// what is known from the start.
    pub fn start(
        config: &Config,
        header: &Header,
        rules: Rules,
        hashes: &[(u64, Hash)],
        state: &mut State,
    ) -> Run {
        let block = block_values(config, header, &rules, hashes);
        if rules.fork >= Fork::Amsterdam {
            state.start_accesses();
        }
        if config.dao_block == Some(header.number) {
            take_from_dao(state);
            state.finish_transaction(rules.fork);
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
        Run {
            block,
            rules,
            used: Usage::default(),
            receipts: Vec::new(),
            bloom: vec![0; 256],
            logs: Vec::new(),
        }
    }

    /// How many logs the transactions have made so far.
    pub fn log_count(&self) -> usize {
        self.logs.len()
    }

    /// Runs the next transaction. If it isn't valid, nothing changes.
    pub fn add(
        &mut self,
        state: &mut State,
        transaction: &Transaction,
    ) -> Result<(), TransactionError> {
        let receipt =
            execute_transaction(state, &self.block, &self.rules, transaction, &mut self.used)?;
        self.keep(state, receipt);
        Ok(())
    }

    /// The same for one that has run ahead, if it would do the same here.
    pub(crate) fn take(
        &mut self,
        state: &mut State,
        transaction: &Transaction,
        finished: Finished,
    ) -> Result<(), TransactionError> {
        check_block_room(&self.block, &self.rules, transaction, &self.used)?;
        state.take_left(finished.left);
        self.keep_part(finished.receipt, &finished.prepared, &finished.used);
        Ok(())
    }

    /// Ends a transaction that has run.
    pub fn keep(&mut self, state: &mut State, mut receipt: Receipt) {
        if self.rules.fork < Fork::Byzantium {
            // Without all that this needs of the state, there is no receipt to compare.
            match state.commit() {
                Ok(root) => receipt.state_root = Some(root),
                Err(problem) => state.note(problem),
            }
        }
        let prepared = receipt.prepare();
        self.keep_receipt(receipt, &prepared);
        state.end_part();
    }

    /// Adds what the next transaction has left, which has run by itself.
    pub(crate) fn keep_part(&mut self, mut receipt: Receipt, prepared: &Prepared, used: &Usage) {
        self.used.add(used);
        receipt.cumulative_gas = self.used.paid_gas;
        self.keep_receipt(receipt, prepared);
    }

    fn keep_receipt(&mut self, receipt: Receipt, prepared: &Prepared) {
        prepared.add_to(&mut self.bloom);
        self.receipts.push(receipt.encode_with(prepared));
        self.logs.extend(receipt.logs);
    }

    /// Does what comes after the transactions. `known` is the access list that the block should
    /// have, if somebody knows that, and its encoding.
    pub fn finish(
        self,
        config: &Config,
        state: &mut State,
        withdrawals: &[&[u8]],
        known: Option<(&Accesses, &[u8])>,
    ) -> Result<Results, Error> {
        for raw in withdrawals {
            withdraw(state, raw)?;
        }
        state.finish_transaction(self.rules.fork);
        let mut requests = Vec::new();
        if self.rules.fork >= Fork::Prague {
            let mut deposits = vec![0u8];
            add_deposits(&mut deposits, &config.deposit_contract, &self.logs)?;
            requests = collect_requests(state, &self.block, &self.rules, deposits)?;
        }
        state.end_part();
        let accesses = state.take_accesses();
        // There is only one way to encode a list.
        let same = known.filter(|(list, _)| list.accounts == accesses.accounts);
        Ok(Results {
            used: self.used,
            receipts: self.receipts,
            bloom: self.bloom,
            requests,
            access_list: match same {
                Some((_, encoded)) => encoded.to_vec(),
                None => accesses.encode(),
            },
            access_list_count: accesses.count(),
            has_known: same.is_some(),
        })
    }
}

/// What the consensus layer wants in a new block.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Attributes {
    pub timestamp: u64,
    pub prev_randao: Hash,
    pub coinbase: Address,
    /// Encoded, as the trie of withdrawals has them.
    pub withdrawals: Vec<Vec<u8>>,
    pub parent_beacon_root: Hash,
    pub slot_number: u64,
    /// Where the gas limit should go, as far as it can in one block.
    pub gas_limit: u64,
    /// The transactions that have to be in there if they can be (EIP-7805).
    pub listed: Vec<Vec<u8>>,
}

/// A new block.
#[derive(Clone, Debug)]
pub struct Built {
    pub header: Header,
    pub fork: Fork,
    pub transactions: Vec<Vec<u8>>,
    pub withdrawals: Vec<Vec<u8>>,
    /// Those that aren't empty.
    pub requests: Vec<Vec<u8>>,
    pub access_list: Vec<u8>,
    /// What the transactions pay to the block's coinbase.
    pub fees: U256,
    /// Those that take too long, and so aren't in there.
    pub slow: Vec<Vec<u8>>,
    /// Whether the time was over before all others had their turn.
    pub is_cut: bool,
}

/// How to choose the transactions of a new block.
#[derive(Clone, Debug)]
pub struct Choosing {
    /// Whether it has to have all of them, or else there is no block.
    pub has_all: bool,
    /// After so much gas there comes no other.
    pub most_gas: u64,
    pub time: Option<TimeLimits>,
    pub extra_data: Vec<u8>,
}

/// How long it may take to choose the transactions of a new block.
#[derive(Clone, Debug)]
pub struct TimeLimits {
    /// After this there comes no other. If the block has to be made again without one that
    /// takes too long, that may take as much time once more.
    pub end: Instant,
    /// What each one may take.
    pub each: Duration,
    /// How many wait for something more important. If there are any, there is no block.
    pub urgent: Arc<AtomicUsize>,
}

impl Choosing {
    /// Those that can be in the block, up to about so much gas.
    pub fn most(gas: u64) -> Choosing {
        Choosing {
            has_all: false,
            most_gas: gas,
            time: None,
            extra_data: b"eth-rattle".to_vec(),
        }
    }
}

/// How much room a new block leaves for what isn't its transactions.
const SPARE_SIZE: usize = 1 << 20;

impl Head {
    /// Makes a block on top of this one from the transactions, in their order. The
    /// state stays where it is.
    pub fn build(
        &mut self,
        config: &Config,
        wanted: &Attributes,
        transactions: &[Vec<u8>],
        mut choosing: Choosing,
    ) -> Result<Built, Error> {
        let mut left = transactions.to_vec();
        let mut slow = Vec::new();
        let mut is_cut = false;
        loop {
            match self.build_once(config, wanted, &left, &choosing) {
                Ok(mut built) => {
                    built.slow = slow;
                    built.is_cut |= is_cut;
                    return Ok(built);
                }
                Err(Error::Slow(place)) if place < left.len() => {
                    slow.push(left.remove(place));
                    if let Some(limits) = &choosing.time {
                        if Instant::now() >= limits.end {
                            // Those before it were fast enough, and there is no time for
                            // others.
                            left.truncate(place);
                            choosing.time = None;
                            is_cut = true;
                        }
                    }
                }
                Err(error) => return Err(error),
            }
        }
    }

    fn build_once(
        &mut self,
        config: &Config,
        wanted: &Attributes,
        transactions: &[Vec<u8>],
        choosing: &Choosing,
    ) -> Result<Built, Error> {
        self.state.start_trial();
        let result = build_block(
            config,
            &self.header,
            &self.hashes,
            &mut self.state,
            wanted,
            transactions,
            choosing,
            &self.seen,
        );
        let problem = self.state.problem();
        self.state.end_trial(self.header.state_root);
        match problem {
            Some(problem) => Err(Error::Unknown(problem)),
            None => result,
        }
    }
}

fn build_block(
    config: &Config,
    parent: &Header,
    hashes: &[(u64, Hash)],
    state: &mut State,
    wanted: &Attributes,
    candidates: &[Vec<u8>],
    choosing: &Choosing,
    seen: &Seen,
) -> Result<Built, Error> {
    let rules = config
        .rules_at(wanted.timestamp)
        .ok_or(Error::UnknownFork)?;
    let mut header = Header::after(parent, &rules, wanted)?;
    header.extra_data = choosing.extra_data.clone();
    let mut run = Run::start(config, &header, rules, hashes, state);
    let mut transactions: Vec<Vec<u8>> = Vec::new();
    let mut is_cut = false;
    let mut size = 0;
    let mut listed = read_listed(&wanted.listed, rules.fork);
    add_listed(&mut run, state, &mut listed, &mut transactions, &mut size);
    for (place, raw) in candidates.iter().enumerate() {
        if choosing.has_all {
            let index = transactions.len();
            let fail = |error: TransactionError| Error::Transaction(index, error);
            let transaction = seen.read_or_check(raw, rules.fork).map_err(fail)?;
            run.add(state, &transaction).map_err(fail)?;
            transactions.push(raw.clone());
            continue;
        }
        if run.used.in_header() >= choosing.most_gas {
            break;
        }
        if let Some(limits) = &choosing.time {
            if Instant::now() >= limits.end {
                is_cut = true;
                break;
            }
        }
        if size + raw.len() > MAX_BLOCK_SIZE - SPARE_SIZE {
            continue;
        }
        let transaction = match seen.read_or_check(raw, rules.fork) {
            Ok(transaction) => transaction,
            Err(_) => continue,
        };
        find_signers(&transaction);
        let is_in = match &choosing.time {
            None => run.add(state, &transaction).is_ok(),
            Some(limits) => match add_in_time(&mut run, state, &transaction, limits) {
                Ok(is_in) => is_in,
                Err(Stop::Time) => return Err(Error::Slow(place)),
                Err(Stop::Waiting) => return Err(Error::Stopped),
            },
        };
        if is_in {
            size += raw.len();
            transactions.push(raw.clone());
        }
    }
    // Some may have needed others to come first.
    add_listed(&mut run, state, &mut listed, &mut transactions, &mut size);
    let mut withdrawals: Vec<&[u8]> = Vec::new();
    for raw in &wanted.withdrawals {
        withdrawals.push(raw);
    }
    let found = run.finish(config, state, &withdrawals, None)?;
    finish_header(
        &mut header,
        &rules,
        state,
        &transactions,
        &wanted.withdrawals,
        &found,
    )?;
    let mut requests = Vec::new();
    for request in found.requests {
        if request.len() > 1 {
            requests.push(request);
        }
    }
    Ok(Built {
        header,
        fork: rules.fork,
        transactions,
        withdrawals: wanted.withdrawals.clone(),
        requests,
        access_list: found.access_list,
        fees: found.used.fees,
        slow: Vec::new(),
        is_cut,
    })
}

/// Adds a transaction to a new block, and returns whether it could be added. If it was
/// stopped, the state is of no use any more.
fn add_in_time(
    run: &mut Run,
    state: &mut State,
    transaction: &Transaction,
    limits: &TimeLimits,
) -> Result<bool, Stop> {
    let brake = Brake::careful(Arc::clone(&limits.urgent), limits.each);
    state.brake = Some(Box::new(brake));
    let added = run.add(state, transaction);
    match state.brake.take().and_then(|brake| brake.stop) {
        Some(stop) => Err(stop),
        None => Ok(added.is_ok()),
    }
}

/// Adds listed transactions to a new block, until none of those that are left can come next.
fn add_listed(
    run: &mut Run,
    state: &mut State,
    listed: &mut Vec<(&[u8], Transaction)>,
    transactions: &mut Vec<Vec<u8>>,
    size: &mut usize,
) {
    loop {
        let before = transactions.len();
        for (raw, transaction) in std::mem::take(listed) {
            let fits = *size + raw.len() <= MAX_BLOCK_SIZE - SPARE_SIZE;
            if fits && run.add(state, &transaction).is_ok() {
                *size += raw.len();
                transactions.push(raw.to_vec());
            } else {
                listed.push((raw, transaction));
            }
        }
        if transactions.len() == before {
            return;
        }
    }
}

/// Fills in what the header of a new block says about it, once it has run.
pub(crate) fn finish_header(
    header: &mut Header,
    rules: &Rules,
    state: &mut State,
    transactions: &[Vec<u8>],
    withdrawals: &[Vec<u8>],
    found: &Results,
) -> Result<(), Error> {
    header.transactions_root = ordered_root(transactions);
    header.receipts_root = ordered_root(&found.receipts);
    header.logs_bloom = found.bloom.clone();
    header.gas_used = found.used.in_header();
    header.blob_gas_used = found.used.blob_gas;
    if rules.fork >= Fork::Shanghai {
        header.withdrawals_root = ordered_root(withdrawals);
    }
    if rules.fork >= Fork::Prague {
        header.requests_hash = requests_hash(&found.requests);
    }
    if rules.fork >= Fork::Amsterdam {
        header.access_list_hash = keccak256(&found.access_list);
    }
    header.state_root = state.commit().map_err(Error::Unknown)?;
    header.hash = keccak256(&header.encode(rules.fork));
    Ok(())
}

/// Puts a block together from its encoded parts. Before Shanghai it has no list
/// of withdrawals.
pub fn encode_block(
    header: &[u8],
    transactions: &[impl AsRef<[u8]>],
    withdrawals: Option<&[Vec<u8>]>,
) -> Vec<u8> {
    let mut rest = Vec::new();
    put_list(&mut rest, &[]);
    if let Some(withdrawals) = withdrawals {
        put_list(&mut rest, &withdrawals.concat());
    }
    // A list goes in as it is, but only if it is one whole list. Two of them, or a part of one,
    // would come out as other transactions than those that the header's root stands for. In a
    // string, they are refused.
    let is_list = |transaction: &[u8]| Reader::of_list(transaction).is_ok();
    let mut size = 0;
    for transaction in transactions {
        let transaction = transaction.as_ref();
        size += match is_list(transaction) {
            true => transaction.len(),
            false => size_of_bytes(transaction),
        };
    }
    // They are most of the block, so they are copied only once.
    let whole = header.len() + size_of_list(size) + rest.len();
    let mut block = Vec::with_capacity(size_of_list(whole));
    start_list(&mut block, whole);
    block.extend_from_slice(header);
    start_list(&mut block, size);
    for transaction in transactions {
        let transaction = transaction.as_ref();
        if is_list(transaction) {
            block.extend_from_slice(transaction);
        } else {
            put_bytes(&mut block, transaction);
        }
    }
    block.extend_from_slice(&rest);
    block
}

/// The encoded transactions and withdrawals of a block, and its header.
pub struct Body {
    pub header: Vec<u8>,
    pub transactions: Vec<Vec<u8>>,
    /// The headers of its uncles.
    pub ommers: Vec<Vec<u8>>,
    pub withdrawals: Option<Vec<Vec<u8>>>,
}

/// Takes a block apart again.
pub fn decode_block(bytes: &[u8]) -> Result<Body, Error> {
    let parts = split(bytes)?;
    let mut ommers = Vec::new();
    let mut items = Reader::of_list(parts.ommers)?;
    while !items.is_empty() {
        ommers.push(items.raw()?.to_vec());
    }
    Ok(Body {
        header: parts.header.to_vec(),
        transactions: to_vectors(&parts.transactions),
        ommers,
        withdrawals: parts.withdrawals.map(|items| to_vectors(&items)),
    })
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
