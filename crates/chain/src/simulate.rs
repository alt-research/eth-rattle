// Blocks that nobody will ever add to a chain, to see what calls would do one
// after another.

use evm::{ETHER, Fork, Hash, State, TRACE_SIZE, Trace, TraceOptions};
use rlp::{put_bytes, put_list, put_u64, put_u256};
use u256::U256;

use crate::block::{Head, Run, finish_header};
use crate::changes::{AccountChange, BlockChange, change_accounts};
use crate::config::{Config, Rules};
use crate::error::{ChangeError, Error, TransactionError};
use crate::execute::{GAS_CAP, Limits, Trial, Usage, try_transaction};
use crate::header::{FIRST_BASE_FEE, Header, NO_OMMERS, next_base_fee};
use crate::ommers::pay_miners;
use crate::transaction::{Access, Authorization, Transaction};

/// What is to run on top of a block.
#[derive(Clone, Debug)]
pub struct Simulation {
    pub blocks: Vec<SimulatedBlock>,
    /// Whether the nonces and the fees have to be right, as in a real block.
    pub is_strict: bool,
    /// Whether ether that moves leaves a log before Amsterdam too.
    pub shows_ether: bool,
    /// How much gas all calls can use together.
    pub most_gas: u64,
}

/// One block of a simulation.
#[derive(Clone, Debug, Default)]
pub struct SimulatedBlock {
    pub number: u64,
    pub timestamp: u64,
    /// What else is different. Its number and time don't count.
    pub change: BlockChange,
    pub accounts: Vec<AccountChange>,
    pub parent_beacon_root: Hash,
    /// Encoded.
    pub withdrawals: Vec<Vec<u8>>,
    pub calls: Vec<SimulatedCall>,
}

/// A call, like a transaction without a signature.
#[derive(Clone, Debug)]
pub struct SimulatedCall {
    /// Its nonce and gas don't count.
    pub transaction: Transaction,
    /// Or else the next one of the sender.
    pub nonce: Option<u64>,
    /// Or else all that the block has left.
    pub gas: Option<u64>,
}

/// A simulated block that has run.
#[derive(Clone, Debug)]
pub struct Simulated {
    pub header: Header,
    pub fork: Fork,
    /// The calls as transactions, and their encodings.
    pub transactions: Vec<(Transaction, Vec<u8>)>,
    pub trials: Vec<Trial>,
    pub withdrawals: Vec<Vec<u8>>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum SimulationError {
    Transaction(TransactionError),
    /// A call asks for more gas than its block has left.
    Gas {
        left: u64,
        wanted: u64,
    },
    Change(ChangeError),
    /// The block with this number can't have a difficulty.
    Difficulty(u64),
    Block(Error),
}

impl Head {
    /// Runs blocks on top of this one. The state stays where it is.
    pub fn simulate(
        &mut self,
        config: &Config,
        wanted: &Simulation,
    ) -> Result<Vec<Simulated>, SimulationError> {
        self.state.start_trial();
        let result = simulate_all(config, &self.header, &self.hashes, &mut self.state, wanted);
        let problem = self.state.problem();
        self.state.end_trial(self.header.state_root);
        match problem {
            Some(problem) => Err(SimulationError::Block(Error::Unknown(problem))),
            None => result,
        }
    }
}

fn simulate_all(
    config: &Config,
    head: &Header,
    hashes: &[(u64, Hash)],
    state: &mut State,
    wanted: &Simulation,
) -> Result<Vec<Simulated>, SimulationError> {
    if wanted.shows_ether {
        state.show_ether();
    }
    let mut hashes = hashes.to_vec();
    let mut parent = head.clone();
    let mut gas_left = wanted.most_gas;
    let mut out = Vec::with_capacity(wanted.blocks.len());
    for block in &wanted.blocks {
        let (mut header, rules) = start_header(config, &parent, block, wanted.is_strict)?;
        state.restore_precompiles();
        change_accounts(state, rules.fork, &block.accounts).map_err(SimulationError::Change)?;
        let mut run = Run::start(config, &header, rules, &hashes, state);
        run.block.has_all_hashes = true;
        if let Some(price) = block.change.blob_base_fee {
            run.block.blob_base_fee = price;
        }
        let mut transactions = Vec::with_capacity(block.calls.len());
        let mut trials = Vec::with_capacity(block.calls.len());
        for call in &block.calls {
            let (transaction, trial) = simulate_call(state, &mut run, call, wanted, gas_left)?;
            gas_left = gas_left.saturating_sub(trial.gas_used);
            let encoded = encode_unsigned(&transaction);
            transactions.push((transaction, encoded));
            trials.push(trial);
        }
        if rules.fork < Fork::Paris {
            pay_miners(state, rules.fork, &header, &[]);
        }
        let mut withdrawals: Vec<&[u8]> = Vec::new();
        if rules.fork >= Fork::Shanghai {
            for raw in &block.withdrawals {
                withdrawals.push(raw);
            }
        }
        let found = run
            .finish(config, state, &withdrawals, None)
            .map_err(SimulationError::Block)?;
        let mut encoded = Vec::with_capacity(transactions.len());
        for (_, raw) in &transactions {
            encoded.push(raw.clone());
        }
        finish_header(
            &mut header,
            &rules,
            state,
            &encoded,
            &block.withdrawals,
            &found,
        )
        .map_err(SimulationError::Block)?;
        hashes.insert(0, (header.number, header.hash));
        parent = header.clone();
        out.push(Simulated {
            header,
            fork: rules.fork,
            transactions,
            trials,
            withdrawals: block.withdrawals.clone(),
        });
    }
    Ok(out)
}

/// The start of a header for a simulated block after `parent`.
fn start_header(
    config: &Config,
    parent: &Header,
    block: &SimulatedBlock,
    is_strict: bool,
) -> Result<(Header, Rules), SimulationError> {
    let change = &block.change;
    let mut difficulty = parent.difficulty;
    // After the merge there is none, whatever the parent has.
    if let Some(rules) = config.rules_at(block.timestamp) {
        if rules.fork >= Fork::Shanghai {
            difficulty = u256::ZERO;
        }
    }
    if let Some(wanted) = change.difficulty {
        if difficulty.is_zero() {
            return Err(SimulationError::Difficulty(block.number));
        }
        difficulty = wanted;
    }
    let rules = config
        .rules_of(block.number, block.timestamp, &difficulty)
        .ok_or(SimulationError::Block(Error::UnknownFork))?;
    let base_fee = match change.base_fee {
        _ if rules.fork < Fork::London => u256::ZERO,
        Some(base_fee) => base_fee,
        None if !is_strict => u256::ZERO,
        None if config.starts_london(block.number) => U256::from_u64(FIRST_BASE_FEE),
        None => next_base_fee(parent).ok_or(SimulationError::Block(Error::BaseFee))?,
    };
    let had_slots = match config.rules_of(parent.number, parent.timestamp, &parent.difficulty) {
        Some(rules) => rules.fork >= Fork::Amsterdam,
        None => false,
    };
    let header = Header {
        hash: [0; 32],
        parent_hash: parent.hash,
        ommers_hash: NO_OMMERS,
        coinbase: change.coinbase.unwrap_or(parent.coinbase),
        state_root: [0; 32],
        transactions_root: [0; 32],
        receipts_root: [0; 32],
        logs_bloom: Vec::new(),
        difficulty,
        number: block.number,
        gas_limit: change.gas_limit.unwrap_or(parent.gas_limit),
        gas_used: 0,
        timestamp: block.timestamp,
        extra_data: Vec::new(),
        prev_randao: change.prev_randao.unwrap_or([0; 32]),
        nonce: vec![0; 8],
        base_fee,
        withdrawals_root: [0; 32],
        blob_gas_used: 0,
        excess_blob_gas: if rules.fork >= Fork::Cancun {
            rules.excess_blob_gas(
                parent.excess_blob_gas,
                parent.blob_gas_used,
                &parent.base_fee,
            )
        } else {
            0
        },
        parent_beacon_root: block.parent_beacon_root,
        requests_hash: [0; 32],
        access_list_hash: [0; 32],
        slot_number: if had_slots {
            parent.slot_number.saturating_add(1)
        } else {
            0
        },
    };
    Ok((header, rules))
}

/// How much gas the next call of a block can have.
fn room(used: &Usage, gas_limit: u64, fork: Fork, is_strict: bool) -> u64 {
    let gas = gas_limit.saturating_sub(used.gas);
    let state_gas = gas_limit.saturating_sub(used.state_gas);
    // Since Amsterdam, what is over EIP-7825's limit can only be state gas.
    if fork >= Fork::Amsterdam && (state_gas < gas || is_strict && gas >= GAS_CAP) {
        state_gas
    } else {
        gas
    }
}

/// Runs a call as a transaction of its block. Returns it with all that it has
/// left open.
fn simulate_call(
    state: &mut State,
    run: &mut Run,
    call: &SimulatedCall,
    wanted: &Simulation,
    gas_left: u64,
) -> Result<(Transaction, Trial), SimulationError> {
    let fork = run.rules.fork;
    let mut transaction = call.transaction.clone();
    transaction.nonce = match call.nonce {
        Some(nonce) => nonce,
        None => state.nonce(&transaction.sender),
    };
    let left = room(&run.used, run.block.gas_limit, fork, wanted.is_strict);
    let has_cap = wanted.is_strict && fork == Fork::Osaka;
    let mut gas = match call.gas {
        Some(gas) if has_cap && gas > GAS_CAP => {
            return Err(SimulationError::Transaction(TransactionError::GasOverCap));
        }
        Some(gas) => gas,
        None if has_cap && left > GAS_CAP => GAS_CAP,
        None => left,
    };
    if gas > left {
        return Err(SimulationError::Gas { left, wanted: gas });
    }
    if gas > gas_left {
        gas = gas_left;
    }
    transaction.gas = gas;
    let limits = Limits {
        as_in_a_block: wanted.is_strict,
        gas_cap: wanted.is_strict,
        is_signed: false,
    };
    let (block, rules) = (&run.block, &run.rules);
    // Only a trace says why a call has failed. This one keeps nothing else.
    let options = TraceOptions::default();
    state.trace = Some(Box::new(Trace::new(&options, TRACE_SIZE, 0)));
    let result = try_transaction(state, block, rules, &transaction, limits, &mut run.used);
    let trace = state.trace.take().unwrap_or_default();
    let (mut receipt, mut trial) = result.map_err(SimulationError::Transaction)?;
    trial.problem = trace.calls.first().and_then(|call| call.error.clone());
    if wanted.shows_ether && fork < Fork::Amsterdam {
        // The chain has no logs of ether that moves.
        let mut logs = Vec::with_capacity(receipt.logs.len());
        for log in receipt.logs {
            if log.address != ETHER {
                logs.push(log);
            }
        }
        receipt.logs = logs;
    }
    run.keep(state, receipt);
    Ok((transaction, trial))
}

fn put_access_list(out: &mut Vec<u8>, list: &[Access]) {
    let mut items = Vec::new();
    for access in list {
        let mut slots = Vec::new();
        for slot in &access.slots {
            put_bytes(&mut slots, &slot.to_be_bytes());
        }
        let mut item = Vec::new();
        put_bytes(&mut item, &access.address);
        put_list(&mut item, &slots);
        put_list(&mut items, &item);
    }
    put_list(out, &items);
}

fn put_authorizations(out: &mut Vec<u8>, list: &[Authorization]) {
    let mut items = Vec::new();
    for authorization in list {
        let mut item = Vec::new();
        put_u256(&mut item, &authorization.chain_id);
        put_bytes(&mut item, &authorization.address);
        put_u64(&mut item, authorization.nonce);
        put_u64(&mut item, authorization.y_parity as u64);
        put_u256(&mut item, &authorization.r);
        put_u256(&mut item, &authorization.s);
        put_list(&mut items, &item);
    }
    put_list(out, &items);
}

/// The encoding of a transaction of type 0 to 4 with zeros for its signature.
pub fn encode_unsigned(transaction: &Transaction) -> Vec<u8> {
    let kind = transaction.kind;
    let mut fields = Vec::new();
    if kind != 0 {
        put_u64(&mut fields, transaction.chain_id.unwrap_or(0));
    }
    put_u64(&mut fields, transaction.nonce);
    if kind >= 2 {
        put_u256(&mut fields, &transaction.max_priority_fee);
    }
    put_u256(&mut fields, &transaction.max_fee);
    put_u64(&mut fields, transaction.gas);
    match &transaction.to {
        Some(to) => put_bytes(&mut fields, to),
        None => put_bytes(&mut fields, &[]),
    }
    put_u256(&mut fields, &transaction.value);
    put_bytes(&mut fields, &transaction.data);
    if kind != 0 {
        put_access_list(&mut fields, &transaction.access_list);
    }
    if kind == 3 {
        put_u256(&mut fields, &transaction.max_blob_fee);
        let mut hashes = Vec::new();
        for hash in &transaction.blob_hashes {
            put_bytes(&mut hashes, hash);
        }
        put_list(&mut fields, &hashes);
    }
    if kind == 4 {
        put_authorizations(&mut fields, &transaction.authorizations);
    }
    let mut i = 0;
    while i < 3 {
        put_u64(&mut fields, 0);
        i += 1;
    }
    let mut out = Vec::new();
    if kind != 0 {
        out.push(kind);
    }
    put_list(&mut out, &fields);
    out
}
