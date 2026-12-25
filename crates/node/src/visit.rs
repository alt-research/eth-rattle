// Questions about the state after a block: what an account has, its proof, and calls. Only the
// start of an answer needs the node, which lends its state. The rest goes on while others have
// the node, so a call that takes seconds holds up neither the consensus layer nor other users.
//
// The memory of the state is shared then, and a block that comes would have to go around that.
// So calls stop when the consensus layer asks for something, and begin again after that.

use std::sync::{Arc, Mutex};

use chain::{Changes, Config, Error, Head, Limits, Transaction, Trial};
use evm::{Address, Code, Fork, Hash, State, Stop, Uses};
use json::Json;
use u256::U256;

use crate::answer::{Answer, Failure, broken, fail, parameter, to_address, to_wide, wrong};
use crate::calls::{Call, create_access_list, estimate, failure, read_request, refusal};
use crate::node::Node;
use crate::show;
use crate::show::{data, object, quantity, text, wide};
use crate::users::{need_block, no_state};

const MOST_PROOFS: usize = 1024;
const MOST_VALUES: usize = 1024;

/// Codes that were read for questions. The node keeps them for the next ones.
pub type Found = Arc<Mutex<Vec<Arc<Code>>>>;

/// The state after a block, and what else calls there need.
pub struct Visit {
    head: Head,
    config: Config,
    codes: Found,
}

impl Visit {
    pub fn new(head: Head, config: Config, codes: Found) -> Visit {
        Visit {
            head,
            config,
            codes,
        }
    }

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
    )
}

/// Reads a question about the state, or nothing for other methods.
pub fn ask(
    node: &mut Node,
    method: &str,
    parameters: &[Json],
) -> Option<Result<Question, Failure>> {
    let read = match method {
        "eth_getBalance" | "eth_getTransactionCount" | "eth_getCode" | "eth_getStorageAt" => {
            // The pool knows better.
            let is_pending = parameters.get(1).and_then(Json::text) == Some("pending");
            if method == "eth_getTransactionCount" && is_pending {
                return None;
            }
            read_account_wish(node, method, parameters)
        }
        "eth_getStorageValues" => read_values(node, parameters),
        "eth_getProof" => read_proof(node, parameters),
        _ if is_call(method) => read_request(node, parameters).map(|(call, at, changes, fork)| {
            let wish = match method {
                "eth_call" => Wish::Call(call, changes),
                "eth_estimateGas" => Wish::Estimate(call, changes, fork),
                _ => Wish::AccessList(call, changes, fork),
            };
            (wish, at)
        }),
        _ => return None,
    };
    Some(read.and_then(|(wish, at)| {
        let visit = node.visit(&at).ok_or(no_state())?.map_err(broken)?;
        Ok(Question { visit, wish })
    }))
}

fn read_account_wish(
    node: &Node,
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
    let at = need_block(node, parameters.get(place))?;
    Ok((Wish::Account(address, field), at))
}

/// Reads which slots of which accounts somebody wants.
fn read_values(node: &Node, parameters: &[Json]) -> Result<(Wish, Hash), Failure> {
    let members = parameter(parameters, 0, "the slots")?.members();
    let mut count = 0;
    for (_, slots) in members {
        count += slots.items().len();
    }
    if count == 0 || count > MOST_VALUES {
        return Err(wrong("from one to 1024 slots"));
    }
    let at = need_block(node, parameters.get(1))?;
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

fn read_proof(node: &Node, parameters: &[Json]) -> Result<(Wish, Hash), Failure> {
    let address = to_address(parameter(parameters, 0, "the address")?)?;
    let slots = parameters.get(1).map_or(&[][..], Json::items);
    if slots.len() > MOST_PROOFS {
        return Err(wrong("too many slots"));
    }
    let at = need_block(node, parameters.get(2))?;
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
