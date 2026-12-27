// Running transactions again to see what they do.

use evm::{
    Block, Fork, State, TRACE_SIZE, Trace, TraceOptions, TracedCall, TracedGas, create_address,
    delegated_to,
};

use crate::block::{Head, Run, split};
use crate::changes::Changes;
use crate::config::{Config, Rules};
use crate::error::{Error, TransactionError};
use crate::execute::Limits;
use crate::header::Header;
use crate::transaction::Transaction;

// What CALL and CREATE are.
const CREATE: u8 = 0xf0;
const CALL: u8 = 0xf1;

/// Starts the trace of a transaction, before that has paid for anything. `gas` is
/// the most that it can use.
pub fn start_trace(
    state: &mut State,
    block: &Block,
    rules: &Rules,
    transaction: &Transaction,
    gas: u64,
) {
    let mut trace = match state.trace.take() {
        Some(trace) => trace,
        None => return,
    };
    let sender = transaction.sender;
    let (op, to) = match transaction.to {
        Some(to) => (CALL, Some(to)),
        None if transaction.frames.is_some() => (CALL, None),
        None => (CREATE, Some(create_address(&sender, transaction.nonce))),
    };
    if trace.has_accounts() {
        trace.touch(&sender);
        trace.touch(&block.coinbase);
        for authorization in &transaction.authorizations {
            if let Some(account) = authorization.signer() {
                trace.touch(&account);
            }
        }
        if let Some(to) = to {
            trace.touch(&to);
            let code = state.watch_code(&to);
            if let Some(target) = delegated_to(rules.fork, &state.code(code).bytes) {
                if rules.fork >= Fork::Prague {
                    trace.touch(&target);
                }
            }
        }
    }
    let call = TracedCall::new(op, sender, to, transaction.value, gas);
    trace.enter(call, &transaction.data);
    state.trace = Some(trace);
}

/// Ends it, when it is clear what the transaction pays.
pub fn end_trace(
    state: &mut State,
    transaction: &Transaction,
    success: bool,
    output: &[u8],
    gas: TracedGas,
) {
    let mut trace = match state.trace.take() {
        Some(trace) => trace,
        None => return,
    };
    if success && transaction.to.is_none() && transaction.frames.is_none() {
        // What a new contract gives is its code.
        let created = create_address(&transaction.sender, transaction.nonce);
        let code = state.watch_code(&created);
        trace.finish(true, &state.code(code).bytes, gas);
    } else {
        trace.finish(success, output, gas);
    }
    state.trace = Some(trace);
}

impl Head {
    /// Traces the transactions of the block after this one, or only the one at some
    /// place. The state stays where it is. If a trace is full, it is the last.
    pub fn trace_block(
        &mut self,
        config: &Config,
        bytes: &[u8],
        only: Option<usize>,
        options: &TraceOptions,
    ) -> Result<Vec<Trace>, Error> {
        // Before Byzantium each transaction commits the state.
        self.state.start_trial();
        let result = trace_transactions(config, self, bytes, only, options);
        let problem = self.state.problem();
        self.state.trace = None;
        self.state.take_accesses();
        self.state.end_trial(self.header.state_root);
        match problem {
            Some(problem) => Err(Error::Unknown(problem)),
            None => result,
        }
    }

    /// The same as `attempt`, with a trace.
    pub fn trace_attempt(
        &mut self,
        config: &Config,
        changes: &Changes,
        transaction: &Transaction,
        options: &TraceOptions,
    ) -> Result<Trace, Error> {
        self.state.trace = Some(Box::new(Trace::new(options, TRACE_SIZE, 0)));
        let result = self.attempt(config, changes, transaction, Limits::default());
        let trace = self.state.trace.take().unwrap_or_default();
        result?;
        Ok(*trace)
    }

    /// Tries calls one after the other, each on the state that the last one has left, and
    /// traces them. Only the first has `changes` to the accounts. If somebody has signed them,
    /// they have to be as in a block.
    pub fn trace_attempts(
        &mut self,
        config: &Config,
        changes: &Changes,
        calls: &[(Transaction, TraceOptions)],
        are_signed: bool,
    ) -> Result<Vec<Trace>, Error> {
        let limits = Limits {
            as_in_a_block: are_signed,
            gas_cap: are_signed,
            is_signed: are_signed,
        };
        let mut out = Vec::with_capacity(calls.len());
        let mut room = TRACE_SIZE;
        let mut result = Ok(());
        for (i, (transaction, options)) in calls.iter().enumerate() {
            self.state.trace = Some(Box::new(Trace::new(options, room, 0)));
            let tried = if i == 0 {
                self.try_changed(config, changes, transaction, limits)
            } else {
                let same_accounts = Changes {
                    accounts: Vec::new(),
                    block: changes.block.clone(),
                };
                self.try_changed(config, &same_accounts, transaction, limits)
            };
            let trace = self.state.trace.take().unwrap_or_default();
            if let Err(error) = tried {
                result = Err(match error {
                    Error::Transaction(_, error) => Error::Transaction(i, error),
                    error => error,
                });
                break;
            }
            room = trace.room;
            out.push(*trace);
        }
        let problem = self.state.problem();
        self.state.go_to(self.header.state_root);
        match problem {
            Some(problem) => Err(Error::Unknown(problem)),
            None => result.map(|_| out),
        }
    }
}

fn trace_transactions(
    config: &Config,
    head: &mut Head,
    bytes: &[u8],
    only: Option<usize>,
    options: &TraceOptions,
) -> Result<Vec<Trace>, Error> {
    let parts = split(bytes)?;
    let (header, rules) = Header::decode(parts.header, config)?;
    let fork = rules.fork;
    let state = &mut head.state;
    let mut run = Run::start(config, &header, rules, &head.hashes, state);
    let mut room = TRACE_SIZE;
    let mut out = Vec::new();
    for (index, raw) in parts.transactions.iter().enumerate() {
        let fail = |error: TransactionError| Error::Transaction(index, error);
        let transaction = Transaction::decode(raw, fork).map_err(fail)?;
        if only.is_some_and(|wanted| wanted != index) {
            run.add(state, &transaction).map_err(fail)?;
            continue;
        }
        state.trace = Some(Box::new(Trace::new(options, room, run.log_count())));
        run.add(state, &transaction).map_err(fail)?;
        let trace = state.trace.take().unwrap_or_default();
        room = trace.room;
        let is_last = trace.is_full || only.is_some();
        out.push(*trace);
        if is_last {
            break;
        }
    }
    Ok(out)
}
