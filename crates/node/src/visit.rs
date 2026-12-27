// Questions about the state after a block: what an account has, its proof, and calls. Only the
// start of an answer needs the node, which lends its state. The rest goes on while others have
// the node, so a call that takes seconds holds up neither the consensus layer nor other users.
//
// The memory of the state is shared then, and a block that comes would have to go around that.
// So calls stop when the consensus layer asks for something, and begin again after that.
//
// Most questions are about the newest block. The first of them leaves the state after that with
// `Quick`, and the others get it from there. The node takes it back before it changes anything.

use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chain::{Changes, Config, Error, Head, Header, Limits, Transaction, Trial};
use chain::{Simulated, Simulation, SimulationError};
use evm::{Address, Brake, Code, Fork, Hash, State, Stop, Trace, TraceOptions, Uses};
use json::Json;
use u256::U256;

use crate::answer::{Answer, Failure, broken, fail, parameter, to_address, to_wide, wrong};
use crate::calls::{Call, create_access_list, estimate, failure, read_request, refusal};
use crate::node::Node;
use crate::parity::{Tries, read_tries};
use crate::show;
use crate::show::{data, object, quantity, text, wide};
use crate::simulate::{Simulating, read_simulation};
use crate::trace::{Tracing, read_trace};
use crate::users::{need_block, no_state};

const MOST_PROOFS: usize = 1024;
const MOST_VALUES: usize = 1024;

/// Codes that were read for questions. The node keeps them for the next ones.
pub type Found = Arc<Mutex<Vec<Arc<Code>>>>;

/// What a question has to know of the chain.
pub trait Chain {
    fn config(&self) -> &Config;
    /// The block that a parameter names.
    fn need(&self, value: Option<&Json>) -> Result<Hash, Failure>;
    fn header(&self, hash: &Hash) -> Option<Arc<Header>>;
}

impl Chain for Node {
    fn config(&self) -> &Config {
        &self.config
    }

    fn need(&self, value: Option<&Json>) -> Result<Hash, Failure> {
        need_block(self, value)
    }

    fn header(&self, hash: &Hash) -> Option<Arc<Header>> {
        self.block(hash).map(|known| known.header)
    }
}

/// Something long that stops when the consensus layer waits.
pub trait Stops {
    /// Whether to give up on it.
    fn must_stop(&mut self) -> bool;
}

impl Stops for Node {
    fn must_stop(&mut self) -> bool {
        Node::must_stop(self)
    }
}

impl Stops for Visit {
    fn must_stop(&mut self) -> bool {
        match &mut self.head.state.brake {
            Some(brake) => brake.is_on(),
            None => false,
        }
    }
}

/// The state after a block that the node has lent, for any number of questions. Nobody runs
/// anything on this one itself.
pub struct Lent {
    pub head: Head,
    pub config: Arc<Config>,
    pub codes: Found,
    pub busy: Arc<AtomicUsize>,
    pub patience: Duration,
}

impl Lent {
    pub fn visit(&self) -> Visit {
        let mut head = self.head.lend();
        let brake = Brake::new(Arc::clone(&self.busy), self.patience);
        head.state.brake = Some(Box::new(brake));
        Visit {
            head,
            config: Arc::clone(&self.config),
            codes: Arc::clone(&self.codes),
        }
    }

    /// Whether some questions have read codes that the others don't know yet. The node has to
    /// take them first.
    fn has_new_codes(&self) -> bool {
        self.codes.lock().map_or(true, |codes| !codes.is_empty())
    }
}

/// This is for questions about the newest block alone.
impl Chain for Lent {
    fn config(&self) -> &Config {
        &self.config
    }

    fn need(&self, _: Option<&Json>) -> Result<Hash, Failure> {
        Ok(self.head.header.hash)
    }

    fn header(&self, _: &Hash) -> Option<Arc<Header>> {
        Some(Arc::new(self.head.header.clone()))
    }
}

/// The state after a block, and what else calls there need.
pub struct Visit {
    head: Head,
    config: Arc<Config>,
    codes: Found,
}

impl Visit {
    pub fn state(&mut self) -> &mut State {
        &mut self.head.state
    }

    /// The gas limit of the block.
    pub fn gas_limit(&self) -> u64 {
        self.head.header.gas_limit
    }

    /// Finds out what a transaction would do after the block.
    pub fn attempt(
        &mut self,
        changes: &Changes,
        transaction: &Transaction,
        limits: Limits,
    ) -> Result<Trial, Error> {
        self.head
            .attempt(&self.config, changes, transaction, limits)
    }

    /// The same, and adds what the call uses of the state.
    pub fn find_uses(
        &mut self,
        changes: &Changes,
        transaction: &Transaction,
        uses: &mut Uses,
    ) -> Result<Trial, Error> {
        self.head
            .find_uses(&self.config, changes, transaction, uses)
    }

    /// The same as `attempt`, with a trace of what it does.
    pub fn trace_attempt(
        &mut self,
        changes: &Changes,
        transaction: &Transaction,
        options: &TraceOptions,
    ) -> Result<Trace, Error> {
        self.head
            .trace_attempt(&self.config, changes, transaction, options)
    }

    /// Tries calls one after the other, and traces them.
    pub fn trace_attempts(
        &mut self,
        changes: &Changes,
        calls: &[(Transaction, TraceOptions)],
        are_signed: bool,
    ) -> Result<Vec<Trace>, Error> {
        self.head
            .trace_attempts(&self.config, changes, calls, are_signed)
    }

    /// Runs blocks of calls after the block, none of which stays.
    pub fn simulate(&mut self, wanted: &Simulation) -> Result<Vec<Simulated>, SimulationError> {
        self.head.simulate(&self.config, wanted)
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Gives back what others can use. If this says why the question was stopped, its answer is
    /// wrong.
    fn end(mut self) -> Option<Stop> {
        let new = self.head.state.take_new_codes();
        if let (false, Ok(mut codes)) = (new.is_empty(), self.codes.lock()) {
            codes.extend(new);
        }
        self.head.state.brake.take()?.stop
    }
}

enum Field {
    Balance,
    Nonce,
    Code,
    Slot(U256),
}

enum Wish {
    Account(Address, Field),
    Values(Vec<(Address, Vec<U256>)>),
    /// Slots of an account, each with whether it was asked for with all its digits.
    Proof(Address, Vec<(U256, bool)>),
    Call(Call, Changes),
    Estimate(Call, Changes, Fork),
    AccessList(Call, Changes, Fork),
    Simulation(Box<Simulating>),
    Trace(Box<Tracing>),
    Tries(Box<Tries>),
}

/// A question that needs the node no more.
pub struct Question {
    visit: Visit,
    wish: Wish,
}

/// Whether this method asks such a question that can take long.
pub fn is_call(method: &str) -> bool {
    matches!(
        method,
        "eth_call" | "eth_estimateGas" | "eth_createAccessList"
    ) || is_large(method)
}

/// Whether it can also take much memory: a trace up to `TRACE_SIZE`, and what 10,000 calls
/// return.
pub fn is_large(method: &str) -> bool {
    matches!(method, "eth_simulateV1" | "debug_traceCall") || is_try(method)
}

fn is_try(method: &str) -> bool {
    matches!(
        method,
        "trace_call" | "trace_callMany" | "trace_rawTransaction"
    )
}

/// Which parameter of a question about the state names the block, or nothing for other methods.
fn place_of_block(method: &str) -> Option<usize> {
    match method {
        "eth_getBalance" | "eth_getTransactionCount" | "eth_getCode" | "eth_getStorageValues" => {
            Some(1)
        }
        "eth_getStorageAt" | "eth_getProof" | "trace_call" => Some(2),
        // It is always about the newest one.
        "trace_rawTransaction" => Some(usize::MAX),
        _ => is_call(method).then_some(1),
    }
}

/// Reads a question about the newest block without the node, if that has lent its state. Others
/// have to go to the node.
pub fn ask_lent(
    lent: &Lent,
    method: &str,
    parameters: &[Json],
) -> Option<Result<Question, Failure>> {
    match parameters.get(place_of_block(method)?) {
        None | Some(Json::Null) => {}
        Some(name) if name.text() == Some("latest") => {}
        _ => return None,
    }
    if lent.has_new_codes() {
        return None;
    }
    let read = read_wish(lent, method, parameters)?;
    Some(read.map(|(wish, _)| Question {
        visit: lent.visit(),
        wish,
    }))
}

/// Reads a question about the state, or nothing for other methods.
pub fn ask(
    node: &mut Node,
    method: &str,
    parameters: &[Json],
) -> Option<Result<Question, Failure>> {
    let read = read_wish(node, method, parameters)?;
    Some(read.and_then(|(wish, at)| {
        let visit = node.visit(&at).ok_or(no_state())?.map_err(broken)?;
        Ok(Question { visit, wish })
    }))
}

/// Reads what somebody wants to know, and about which block.
fn read_wish(
    chain: &impl Chain,
    method: &str,
    parameters: &[Json],
) -> Option<Result<(Wish, Hash), Failure>> {
    Some(match method {
        "eth_getBalance" | "eth_getTransactionCount" | "eth_getCode" | "eth_getStorageAt" => {
            // The pool knows better.
            let is_pending = parameters.get(1).and_then(Json::text) == Some("pending");
            if method == "eth_getTransactionCount" && is_pending {
                return None;
            }
            read_account_wish(chain, method, parameters)
        }
        "eth_getStorageValues" => read_values(chain, parameters),
        "eth_getProof" => read_proof(chain, parameters),
        "eth_simulateV1" => read_simulation(chain, parameters)
            .map(|(simulation, at)| (Wish::Simulation(Box::new(simulation)), at)),
        "debug_traceCall" => {
            read_trace(chain, parameters).map(|(trace, at)| (Wish::Trace(Box::new(trace)), at))
        }
        _ if is_try(method) => read_tries(chain, method, parameters)
            .map(|(tries, at)| (Wish::Tries(Box::new(tries)), at)),
        _ if is_call(method) => read_request(chain, parameters).map(|(call, at, changes, fork)| {
            let wish = match method {
                "eth_call" => Wish::Call(call, changes),
                "eth_estimateGas" => Wish::Estimate(call, changes, fork),
                _ => Wish::AccessList(call, changes, fork),
            };
            (wish, at)
        }),
        _ => return None,
    })
}

fn read_account_wish(
    chain: &impl Chain,
    method: &str,
    parameters: &[Json],
) -> Result<(Wish, Hash), Failure> {
    let address = to_address(parameter(parameters, 0, "the address")?)?;
    let (field, place) = match method {
        "eth_getBalance" => (Field::Balance, 1),
        "eth_getTransactionCount" => (Field::Nonce, 1),
        "eth_getCode" => (Field::Code, 1),
        _ => {
            let key = to_wide(parameter(parameters, 1, "the slot")?, "the slot")?;
            (Field::Slot(key), 2)
        }
    };
    let at = chain.need(parameters.get(place))?;
    Ok((Wish::Account(address, field), at))
}

/// Reads which slots of which accounts somebody wants.
fn read_values(chain: &impl Chain, parameters: &[Json]) -> Result<(Wish, Hash), Failure> {
    let members = parameter(parameters, 0, "the slots")?.members();
    let mut count = 0;
    for (_, slots) in members {
        count += slots.items().len();
    }
    if count == 0 || count > MOST_VALUES {
        return Err(wrong("from one to 1024 slots"));
    }
    let at = chain.need(parameters.get(1))?;
    let mut wanted = Vec::with_capacity(members.len());
    for (address, slots) in members {
        let address = to_address(&text(address))?;
        let mut keys = Vec::with_capacity(slots.items().len());
        for slot in slots.items() {
            keys.push(to_wide(slot, "a slot")?);
        }
        wanted.push((address, keys));
    }
    Ok((Wish::Values(wanted), at))
}

fn read_proof(chain: &impl Chain, parameters: &[Json]) -> Result<(Wish, Hash), Failure> {
    let address = to_address(parameter(parameters, 0, "the address")?)?;
    let slots = parameters.get(1).map_or(&[][..], Json::items);
    if slots.len() > MOST_PROOFS {
        return Err(wrong("too many slots"));
    }
    let at = chain.need(parameters.get(2))?;
    let mut keys = Vec::with_capacity(slots.len());
    for slot in slots {
        // The key comes back in the form in which it was asked for.
        let is_whole = slot.text().unwrap_or("").len() > 34;
        keys.push((to_wide(slot, "a slot")?, is_whole));
    }
    Ok((Wish::Proof(address, keys), at))
}

impl Question {
    /// Answers it, unless it had to stop.
    pub fn answer(self) -> Result<Answer, Stop> {
        let Question { mut visit, wish } = self;
        let answer = match wish {
            Wish::Account(address, field) => {
                let answer = show_field(visit.state(), &address, field);
                known(visit.state(), answer)
            }
            Wish::Values(wanted) => {
                let answer = show_values(visit.state(), &wanted);
                known(visit.state(), answer)
            }
            Wish::Proof(address, slots) => prove(visit.state(), &address, &slots)
                .map_err(damaged)
                .and_then(|answer| known(visit.state(), answer)),
            Wish::Call(call, changes) => {
                match visit.attempt(&changes, &call.transaction, Limits::default()) {
                    Ok(trial) if trial.success => Ok(data(&trial.output)),
                    Ok(trial) => Err(failure(&trial)),
                    Err(error) => Err(refusal(error)),
                }
            }
            Wish::Estimate(call, changes, fork) => estimate(&mut visit, call, &changes, fork),
            Wish::AccessList(call, changes, fork) => {
                create_access_list(&mut visit, call, &changes, fork)
            }
            Wish::Simulation(simulation) => simulation.answer(&mut visit),
            Wish::Trace(trace) => trace.answer(&mut visit),
            Wish::Tries(tries) => tries.answer(&mut visit),
        };
        match visit.end() {
            Some(stop) => Err(stop),
            None => Ok(answer),
        }
    }
}

/// What to say of a question that has stopped, if nobody asks again.
pub fn stopped(stop: Stop) -> Failure {
    match stop {
        Stop::Waiting => fail(-32000, "the node has no time for this now"),
        Stop::Time => fail(-32000, "this takes too long"),
    }
}

fn damaged(problem: trie::TrieError) -> Failure {
    broken(format!("the state is damaged: {problem:?}"))
}

/// An answer from the state, if all of it could be read. Otherwise it may be wrong.
fn known(state: &State, answer: Json) -> Answer {
    match state.problem() {
        Some(problem) => Err(broken(format!("the state is damaged: {problem:?}"))),
        None => Ok(answer),
    }
}

fn show_field(state: &mut State, address: &Address, field: Field) -> Json {
    match field {
        Field::Balance => wide(&state.balance(address)),
        Field::Nonce => quantity(state.nonce(address)),
        Field::Code => {
            let place = state.code_of(address);
            data(&state.code(place).bytes)
        }
        Field::Slot(key) => data(&state.slot(address, &key).to_be_bytes()),
    }
}

fn show_values(state: &mut State, wanted: &[(Address, Vec<U256>)]) -> Json {
    let mut out = Vec::with_capacity(wanted.len());
    for (address, keys) in wanted {
        let mut values = Vec::with_capacity(keys.len());
        for key in keys {
            values.push(data(&state.slot(address, key).to_be_bytes()));
        }
        out.push((json::to_hex(address), Json::List(values)));
    }
    Json::Object(out)
}

/// An account with the nodes of the tries that prove it.
fn prove(
    state: &mut State,
    address: &Address,
    slots: &[(U256, bool)],
) -> Result<Json, trie::TrieError> {
    let (root, nodes) = state.prove_account(address)?;
    let mut shown = Vec::with_capacity(slots.len());
    for (key, is_whole) in slots {
        let value = state.slot(address, key);
        let name = match is_whole {
            true => data(&key.to_be_bytes()),
            false => wide(key),
        };
        shown.push(object(vec![
            ("key", name),
            ("value", wide(&value)),
            ("proof", show::list_of_data(&state.prove_slot(&root, key)?)),
        ]));
    }
    // Zeros tell an account that isn't there from an empty one.
    let is_there = state.exists(address);
    let code_hash = match is_there {
        true => state.code_hash(address),
        false => [0; 32],
    };
    Ok(object(vec![
        ("address", data(address)),
        ("accountProof", show::list_of_data(&nodes)),
        ("balance", wide(&state.balance(address))),
        ("codeHash", data(&code_hash)),
        ("nonce", quantity(state.nonce(address))),
        ("storageHash", data(if is_there { &root } else { &[0; 32] })),
        ("storageProof", Json::List(shown)),
    ]))
}
