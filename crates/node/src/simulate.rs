// Blocks of calls that nobody will ever add to a chain.

use chain::{Body, Config, Rules, Trial};
use chain::{Error, Simulated, SimulatedBlock, SimulatedCall, Simulation, SimulationError};
use chain::{TransactionError, encode_block, transaction_hash};
use evm::{Fork, Hash};
use json::Json;

use crate::answer::{Answer, Failure, broken, fail, parameter, wrong};
use crate::calls::{change_failure, most_call_gas, read_call, revert_text};
use crate::overrides::{read_accounts, read_block};
use crate::show;
use crate::show::{LogPlace, View, data, object, quantity, text};
use crate::users::{no_state, rules_of, stopped};
use crate::visit::{Chain, Stops, Visit};

const MOST_BLOCKS: u64 = 256;
const MOST_CALLS_IN_BLOCK: usize = 5000;
const MOST_CALLS: usize = 10_000;
/// How many seconds there are between two blocks, if nobody says otherwise.
pub(crate) const BLOCK_TIME: u64 = 12;

/// The failures that the execution APIs have numbers for.
fn transaction_failure(error: TransactionError) -> Failure {
    let code = match error {
        TransactionError::NonceTooLow => -38010,
        TransactionError::NonceTooHigh => -38011,
        TransactionError::MaxFeeUnderBaseFee => -38012,
        TransactionError::IntrinsicGas | TransactionError::FloorGas => -38013,
        TransactionError::Funds => -38014,
        TransactionError::SenderIsContract => -38024,
        TransactionError::InitCodeSize => -38025,
        TransactionError::GasOverCap | TransactionError::PriorityFeeOverMaxFee => -32602,
        _ => -32603,
    };
    fail(code, &format!("a call can't run: {error:?}"))
}

fn simulation_failure(error: SimulationError) -> Failure {
    match error {
        SimulationError::Transaction(error) => transaction_failure(error),
        SimulationError::Gas { left, wanted } => fail(
            -38015,
            &format!("a call asks for {wanted} gas, and its block has only {left} left"),
        ),
        SimulationError::Change(error) => change_failure(error),
        SimulationError::Difficulty(number) => fail(
            -32602,
            &format!("block {number} is after the merge, so it has no difficulty"),
        ),
        SimulationError::Block(Error::Unknown(problem)) => {
            broken(format!("the state is damaged: {problem:?}"))
        }
        SimulationError::Block(error) => fail(-32603, &format!("a block can't run: {error:?}")),
    }
}

/// Reads all blocks, and adds empty ones where there are gaps between their
/// numbers.
fn read_blocks(
    config: &Config,
    items: &[Json],
    (first, mut time): (u64, u64),
) -> Result<Vec<SimulatedBlock>, Failure> {
    let mut out: Vec<SimulatedBlock> = Vec::with_capacity(items.len());
    let mut number = first;
    let mut count = 0;
    for item in items {
        let calls = item.get("calls").map_or(&[][..], Json::items);
        count += calls.len();
        if calls.len() > MOST_CALLS_IN_BLOCK || count > MOST_CALLS {
            return Err(fail(-38026, "too many calls"));
        }
        let (change, extras) = match item.get("blockOverrides") {
            Some(block) => read_block(block)?,
            None => Default::default(),
        };
        let wanted = match change.number {
            Some(wanted) => wanted,
            None => number.checked_add(1).ok_or(wrong("the block's number"))?,
        };
        if wanted <= number {
            return Err(fail(
                -38020,
                &format!("block {wanted} can't come after block {number}"),
            ));
        }
        if wanted - first > MOST_BLOCKS {
            return Err(fail(-38026, "too many blocks"));
        }
        while number + 1 < wanted {
            number += 1;
            time = time.saturating_add(BLOCK_TIME);
            out.push(SimulatedBlock {
                number,
                timestamp: time,
                ..SimulatedBlock::default()
            });
        }
        number = wanted;
        let timestamp = change.timestamp.unwrap_or(time.saturating_add(BLOCK_TIME));
        if timestamp <= time {
            return Err(fail(
                -38021,
                &format!("a block at {timestamp} can't come after one at {time}"),
            ));
        }
        time = timestamp;
        let fork = match config.rules_at(timestamp) {
            Some(rules) => rules.fork,
            // This is before the merge.
            None => Fork::Frontier,
        };
        let fork = match config.rules_of(number, timestamp, &u256::ONE) {
            Some(rules) if fork < Fork::Shanghai => rules.fork,
            _ => fork,
        };
        let mut block = SimulatedBlock {
            number,
            timestamp,
            accounts: match item.get("stateOverrides") {
                Some(accounts) => read_accounts(accounts)?,
                None => Vec::new(),
            },
            parent_beacon_root: extras.beacon_root.unwrap_or([0; 32]),
            withdrawals: extras.withdrawals.unwrap_or_default(),
            calls: Vec::with_capacity(calls.len()),
            change,
        };
        for value in calls {
            let call = read_call(config, value, fork)?;
            block.calls.push(SimulatedCall {
                transaction: call.transaction,
                nonce: call.nonce,
                gas: call.gas,
            });
        }
        out.push(block);
    }
    Ok(out)
}

fn show_call(trial: &Trial, logs: Vec<Json>) -> Json {
    let mut out = vec![
        ("logs", Json::List(logs)),
        ("gasUsed", quantity(trial.gas_used)),
        ("maxUsedGas", quantity(trial.most_gas_used)),
        ("status", quantity(trial.success as u64)),
    ];
    if trial.success {
        out.push(("returnData", data(&trial.output)));
        return object(out);
    }
    out.push(("returnData", text("0x")));
    let error = if trial.halted {
        vec![
            ("message", text("out of gas")),
            ("code", Json::Number(String::from("-32015"))),
        ]
    } else {
        vec![
            ("message", Json::Text(revert_text(&trial.output))),
            ("code", Json::Number(String::from("3"))),
            ("data", data(&trial.output)),
        ]
    };
    out.push(("error", object(error)));
    object(out)
}

fn show_block(block: &Simulated, rules: &Rules, with_transactions: bool) -> Json {
    let view = View::of(&block.header, rules);
    let mut raw = Vec::with_capacity(block.transactions.len());
    for (_, encoded) in &block.transactions {
        raw.push(encoded.clone());
    }
    let withdrawals: &[Vec<u8>] = &block.withdrawals;
    let has_withdrawals = block.fork >= Fork::Shanghai;
    let header = block.header.encode(block.fork);
    let encoded = encode_block(&header, &raw, has_withdrawals.then_some(withdrawals));
    let body = Body {
        header,
        transactions: raw,
        ommers: Vec::new(),
        withdrawals: has_withdrawals.then(|| withdrawals.to_vec()),
    };
    let mut shown = show::block(view, &body, encoded.len(), false);

    let mut calls = Vec::with_capacity(block.trials.len());
    let mut transactions = Vec::with_capacity(block.trials.len());
    let mut before = 0;
    for (index, trial) in block.trials.iter().enumerate() {
        let (transaction, encoded) = &block.transactions[index];
        let hash = transaction_hash(encoded, block.fork);
        let place = LogPlace {
            block: view,
            transaction: hash,
            index,
            before,
        };
        let mut logs = Vec::with_capacity(trial.logs.len());
        for (i, log) in trial.logs.iter().enumerate() {
            logs.push(show::log(log, &place, i, false));
        }
        before += trial.logs.len();
        calls.push(show_call(trial, logs));
        if with_transactions {
            let unsigned = [u256::ZERO; 3];
            let place = Some((view, index));
            let whole = show::transaction_parts(block.fork, transaction, &hash, &unsigned, place);
            transactions.push(whole.unwrap_or(Json::Null));
        }
    }
    if let Json::Object(members) = &mut shown {
        if with_transactions {
            for member in members.iter_mut() {
                if member.0 == "transactions" {
                    member.1 = Json::List(std::mem::take(&mut transactions));
                }
            }
        }
        members.push((String::from("calls"), Json::List(calls)));
    }
    shown
}

/// Blocks to simulate, and how to show them.
pub struct Simulating {
    blocks: Simulation,
    with_transactions: bool,
}

/// Reads such a question, and after which block that is.
pub fn read_simulation(
    chain: &impl Chain,
    parameters: &[Json],
) -> Result<(Simulating, Hash), Failure> {
    let wanted = parameter(parameters, 0, "the blocks")?;
    let items = wanted.get("blockStateCalls").map_or(&[][..], Json::items);
    if items.is_empty() {
        return Err(wrong("there are no blocks"));
    }
    if items.len() as u64 > MOST_BLOCKS {
        return Err(fail(-38026, "too many blocks"));
    }
    let at = chain.need(parameters.get(1))?;
    let header = chain.header(&at).ok_or(no_state())?;
    let start = (header.number, header.timestamp);
    let is_set = |name: &str| matches!(wanted.get(name), Some(Json::Bool(true)));
    let blocks = read_blocks(chain.config(), items, start)?;
    // The last block has the newest rules.
    let time = blocks
        .last()
        .map_or(header.timestamp, |block| block.timestamp);
    let fork = match chain.config().rules_at(time) {
        Some(rules) => rules.fork,
        None => Fork::Frontier,
    };
    let simulating = Simulating {
        blocks: Simulation {
            blocks,
            is_strict: is_set("validation"),
            shows_ether: is_set("traceTransfers"),
            most_gas: most_call_gas(fork),
        },
        with_transactions: is_set("returnFullTransactions"),
    };
    Ok((simulating, at))
}

impl Simulating {
    pub fn answer(self, visit: &mut Visit) -> Answer {
        let blocks = visit.simulate(&self.blocks).map_err(simulation_failure)?;
        let mut out = Vec::with_capacity(blocks.len());
        for block in &blocks {
            if visit.must_stop() {
                return Err(stopped());
            }
            let rules = rules_of(visit.config(), &block.header)?;
            out.push(show_block(block, &rules, self.with_transactions));
        }
        Ok(Json::List(out))
    }
}
