// Calls that aren't transactions: what they would do, how much gas they need, and
// what they use of the state.

use chain::{
    Access, AccountChange, Authorization, BlockChange, ChangeError, Changes, Error, Limits,
    Transaction, Trial,
};
use evm::{Address, Fork, Hash, Uses, create_address, is_precompile};
use json::Json;
use u256::U256;

use crate::answer::{
    Answer, Failure, broken, fail, parameter, to_address, to_bytes, to_hash, to_number, to_wide,
    wrong,
};
use crate::node::Node;
use crate::overrides::{read_accounts, read_block_of_call};
use crate::show;
use crate::show::{data, object, quantity};
use crate::users::{need_block, no_state};

/// How much gas a call can use that isn't a transaction.
pub const MOST_CALL_GAS: u64 = 50_000_000;
/// What a plain transfer may cost.
const TRANSFER_GAS: u64 = 21_000;
/// What a call with ether leaves the other contract at least.
const STIPEND: u64 = 2300;
/// How often to run a call again to find out what else it uses.
const MOST_ROUNDS: usize = 64;

// Reading calls.

fn access_list(value: &Json) -> Result<Vec<Access>, Failure> {
    let mut out = Vec::new();
    for item in value.items() {
        let address = item.get("address").ok_or(wrong("the access list"))?;
        let mut slots = Vec::new();
        if let Some(keys) = item.get("storageKeys") {
            for key in keys.items() {
                slots.push(to_wide(key, "a slot")?);
            }
        }
        out.push(Access {
            address: to_address(address)?,
            slots,
        });
    }
    Ok(out)
}

fn authorizations(value: &Json) -> Result<Vec<Authorization>, Failure> {
    let mut out = Vec::new();
    for item in value.items() {
        let field = |name: &str| item.get(name).ok_or(wrong("an authorization"));
        let y_parity = match item.get("yParity") {
            Some(parity) => to_number(parity)?,
            None => to_number(field("v")?)?,
        };
        out.push(Authorization {
            chain_id: to_wide(field("chainId")?, "the chain")?,
            address: to_address(field("address")?)?,
            nonce: to_number(field("nonce")?)?,
            y_parity: u8::try_from(y_parity).map_err(|_| wrong("yParity"))?,
            r: to_wide(field("r")?, "r")?,
            s: to_wide(field("s")?, "s")?,
        });
    }
    Ok(out)
}

/// What somebody wants to call.
pub struct Call {
    /// Like a transaction without a signature. If no gas is named, this has the
    /// most that there can be, and its nonce is zero.
    pub transaction: Transaction,
    pub nonce: Option<u64>,
    pub gas: Option<u64>,
}

/// A member of an object that isn't null.
pub fn given<'a>(value: &'a Json, name: &str) -> Option<&'a Json> {
    match value.get(name) {
        None | Some(Json::Null) => None,
        Some(value) => Some(value),
    }
}

/// Reads what a call is to do, for a block of this fork.
pub fn read_call(node: &Node, value: &Json, fork: Fork) -> Result<Call, Failure> {
    if !matches!(value, Json::Object(_)) {
        return Err(wrong("the call"));
    }
    if given(value, "frames").is_some() {
        return Err(wrong("calls can't have frames here"));
    }
    let amount = |name: &str| match given(value, name) {
        Some(value) => to_wide(value, name),
        None => Ok(u256::ZERO),
    };
    let address = |name: &str| -> Result<Option<Address>, Failure> {
        match given(value, name) {
            Some(value) => Ok(Some(to_address(value)?)),
            None => Ok(None),
        }
    };
    let number = |name: &str| -> Result<Option<u64>, Failure> {
        match given(value, name) {
            Some(value) => Ok(Some(to_number(value)?)),
            None => Ok(None),
        }
    };
    if let Some(id) = number("chainId")? {
        if id != node.config.chain_id {
            return Err(fail(-32000, "the call is for another chain"));
        }
    }
    let data = match (given(value, "input"), given(value, "data")) {
        (Some(input), Some(data)) if input.bytes() != data.bytes() => {
            return Err(wrong("input and data differ"));
        }
        (Some(data), _) | (None, Some(data)) => to_bytes(data, "the data")?,
        (None, None) => Vec::new(),
    };

    let has_price = given(value, "gasPrice").is_some();
    let has_fees =
        given(value, "maxFeePerGas").is_some() || given(value, "maxPriorityFeePerGas").is_some();
    if has_price && has_fees {
        return Err(wrong("both gasPrice and maxFeePerGas"));
    }
    if has_fees && fork < Fork::London {
        return Err(fail(-32000, "before London there is only gasPrice"));
    }
    let blobs = given(value, "blobVersionedHashes");
    let mut blob_hashes = Vec::new();
    if let Some(blobs) = blobs {
        for hash in blobs.items() {
            blob_hashes.push(to_hash(hash)?);
        }
    }
    let agreed = given(value, "authorizationList");
    let list = given(value, "accessList");
    // The type that a transaction with such fields has.
    let kind = match (agreed, blobs, list) {
        (Some(_), Some(_), _) => return Err(wrong("both blobs and authorizations")),
        (Some(_), None, _) => 4,
        (None, Some(_), _) => 3,
        (None, None, Some(_)) if has_price || fork < Fork::London => 1,
        (None, None, None) if has_price || fork < Fork::London => 0,
        _ => 2,
    };
    let (max_fee, max_priority_fee) = if has_price {
        (amount("gasPrice")?, amount("gasPrice")?)
    } else {
        (amount("maxFeePerGas")?, amount("maxPriorityFeePerGas")?)
    };
    let gas = number("gas")?;
    Ok(Call {
        nonce: number("nonce")?,
        gas,
        transaction: Transaction {
            kind,
            chain_id: Some(node.config.chain_id),
            nonce: 0,
            max_priority_fee,
            max_fee,
            gas: match gas {
                Some(gas) if gas < MOST_CALL_GAS => gas,
                _ => MOST_CALL_GAS,
            },
            to: address("to")?,
            value: amount("value")?,
            data,
            access_list: match list {
                Some(list) => access_list(list)?,
                None => Vec::new(),
            },
            max_blob_fee: amount("maxFeePerBlobGas")?,
            blob_hashes,
            authorizations: match agreed {
                Some(agreed) => authorizations(agreed)?,
                None => Vec::new(),
            },
            sender: address("from")?.unwrap_or([0u8; 20]),
            frames: None,
        },
    })
}

/// Reads a call, the block after which it is to run, and what it wants to be
/// different there. These are the first parameters of many methods.
pub fn read_request(
    node: &Node,
    parameters: &[Json],
) -> Result<(Call, Hash, Changes, Fork), Failure> {
    let value = parameter(parameters, 0, "the call")?;
    let blobs = given(value, "blobVersionedHashes").map_or(0, |hashes| hashes.items().len());
    if given(value, "maxFeePerBlobGas").is_some() && blobs == 0 {
        return Err(fail(-32000, "maxFeePerBlobGas without blobs"));
    }
    let at = need_block(node, parameters.get(1))?;
    let accounts = match parameters.get(2) {
        Some(accounts) => read_accounts(accounts)?,
        None => Vec::new(),
    };
    let block = match parameters.get(3) {
        Some(block) => read_block_of_call(block)?,
        None => BlockChange::default(),
    };
    let (call, changes, fork) = read_with(node, value, &at, accounts, block)?;
    Ok((call, at, changes, fork))
}

/// The same when the changes have been read already.
pub fn read_with(
    node: &Node,
    value: &Json,
    at: &Hash,
    accounts: Vec<AccountChange>,
    block: BlockChange,
) -> Result<(Call, Changes, Fork), Failure> {
    let header = match node.block(at) {
        Some(known) => known.header,
        None => return Err(no_state()),
    };
    let fork = match block.rules(&node.config, &header) {
        Some(rules) => rules.fork,
        None => return Err(fail(-32000, "no fork is known for this block")),
    };
    let call = read_call(node, value, fork)?;
    Ok((call, Changes { accounts, block }, fork))
}

// Running calls.

/// Why a contract has failed, as far as Solidity says it.
fn reason(output: &[u8]) -> Option<String> {
    if output.len() == 36 && output[..4] == [0x4e, 0x48, 0x7b, 0x71] {
        // What Solidity's own checks give.
        return Some(format!(
            "panic {}",
            U256::from_be_slice(&output[4..]).to_u64()?
        ));
    }
    required(output)
}

/// The text of a failure that a contract has written with `require`.
pub fn required(output: &[u8]) -> Option<String> {
    if output.len() < 68 || output[..4] != [0x08, 0xc3, 0x79, 0xa0] {
        return None;
    }
    let size = U256::from_be_slice(&output[36..68]).to_u64()? as usize;
    let rest = &output[68..];
    if size > rest.len() {
        return None;
    }
    let text = std::str::from_utf8(&rest[..size]).ok()?;
    Some(String::from(text))
}

/// Why a contract has gone back, as other clients say it.
pub fn revert_text(output: &[u8]) -> String {
    match reason(output) {
        Some(reason) => format!("execution reverted: {reason}"),
        None => String::from("execution reverted"),
    }
}

pub fn change_failure(error: ChangeError) -> Failure {
    let (address, text) = match error {
        ChangeError::NotPrecompile(address) => (address, "isn't a precompiled contract"),
        ChangeError::AlreadyChanged(address) => (address, "has changes of its own"),
    };
    fail(
        -32000,
        &format!("account {} {text}", json::to_hex(&address)),
    )
}

pub fn attempt(
    node: &mut Node,
    at: &Hash,
    changes: &Changes,
    call: &Transaction,
    limits: Limits,
) -> Result<Trial, Failure> {
    match node.attempt(at, changes, call, limits) {
        Some(Ok(trial)) => Ok(trial),
        Some(Err(error)) => Err(refusal(error)),
        None => Err(no_state()),
    }
}

/// What to say of a call that hasn't run.
pub fn refusal(error: Error) -> Failure {
    match error {
        Error::Unknown(problem) => broken(format!("the state is damaged: {problem:?}")),
        Error::Transaction(_, error) => fail(-32000, &format!("the call can't run: {error:?}")),
        Error::Change(error) => change_failure(error),
        error => fail(-32000, &format!("{error:?}")),
    }
}

/// What to say of a call that has failed.
pub fn failure(trial: &Trial) -> Failure {
    if trial.halted {
        return fail(-32000, "the call failed or ran out of gas");
    }
    Failure {
        code: 3,
        message: revert_text(&trial.output),
        data: Some(trial.output.clone()),
    }
}

pub fn call(node: &mut Node, parameters: &[Json]) -> Answer {
    let (call, at, changes, _) = read_request(node, parameters)?;
    let trial = attempt(node, &at, &changes, &call.transaction, Limits::default())?;
    if trial.success {
        Ok(data(&trial.output))
    } else {
        Err(failure(&trial))
    }
}

/// The balance and the size of the code that accounts have for a call.
fn read_account(
    node: &mut Node,
    at: &Hash,
    changes: &Changes,
    address: &Address,
) -> Result<(U256, usize), Failure> {
    let state = node.state(at).ok_or(no_state())?;
    let mut balance = state.balance(address);
    let place = state.code_of(address);
    let mut size = state.code(place).bytes.len();
    for change in &changes.accounts {
        if change.address == *address {
            balance = change.balance.unwrap_or(balance);
            if let Some(code) = &change.code {
                size = code.len();
            }
        }
    }
    Ok((balance, size))
}

/// The most gas that a call can have.
fn most_gas(
    node: &mut Node,
    at: &Hash,
    changes: &Changes,
    call: &Call,
    fork: Fork,
) -> Result<u64, Failure> {
    let mut most = match (changes.block.gas_limit, node.block(at)) {
        (Some(gas_limit), _) => gas_limit,
        (None, Some(known)) => known.header.gas_limit,
        (None, None) => return Err(no_state()),
    };
    if let Some(gas) = call.gas {
        if gas >= TRANSFER_GAS {
            most = gas;
        }
    }
    if fork == Fork::Osaka && most > chain::GAS_CAP {
        most = chain::GAS_CAP;
    }
    // Nobody can use more gas than they can pay for.
    let transaction = &call.transaction;
    if !transaction.max_fee.is_zero() {
        let (balance, _) = read_account(node, at, changes, &transaction.sender)?;
        let blob_gas = chain::BLOB_GAS * transaction.blob_hashes.len() as u64;
        let blobs = transaction
            .max_blob_fee
            .checked_mul(&U256::from_u64(blob_gas));
        let left = balance.checked_sub(&transaction.value);
        let left = match (left, blobs) {
            (Some(left), Some(blobs)) => left.checked_sub(&blobs),
            _ => None,
        };
        let left = left.ok_or(fail(-32000, "insufficient funds for transfer"))?;
        let affordable = left.div(&transaction.max_fee).saturating_u64();
        if affordable < most {
            most = affordable;
        }
    }
    Ok(if most < MOST_CALL_GAS {
        most
    } else {
        MOST_CALL_GAS
    })
}

/// Finds a gas limit that is enough for a call, and at most 1.5% more than that.
/// Other clients go the same way, so that they all come to the same number.
pub fn estimate(node: &mut Node, parameters: &[Json]) -> Answer {
    let (mut call, at, changes, fork) = read_request(node, parameters)?;
    let limits = Limits {
        gas_cap: fork >= Fork::Amsterdam,
        ..Limits::default()
    };
    let most = most_gas(node, &at, &changes, &call, fork)?;
    // A plain transfer runs no code, so it needs just what it uses.
    if let (Some(to), true) = (call.transaction.to, call.transaction.data.is_empty()) {
        let (_, code_size) = read_account(node, &at, &changes, &to)?;
        if code_size == 0 {
            call.transaction.gas = TRANSFER_GAS;
            let tried = node.attempt(&at, &changes, &call.transaction, limits);
            if let Some(Ok(trial)) = tried {
                if trial.success {
                    return Ok(quantity(trial.gas_used));
                }
            }
        }
    }
    call.transaction.gas = most;
    let trial = attempt(node, &at, &changes, &call.transaction, limits)?;
    if !trial.success {
        return Err(failure(&trial));
    }
    // What was used is the least that it can be. Refunds come only at the end, and
    // each call keeps a 64th for its caller, so it often takes some more.
    let mut too_little = trial.gas_used.saturating_sub(1);
    let mut enough = most;
    let mut next = trial.most_gas_used.saturating_add(STIPEND) as u128 * 64 / 63;
    let mut is_first = true;
    while too_little + 1 < enough {
        if !is_first {
            if (enough - too_little) as u128 * 1000 < enough as u128 * 15 {
                break;
            }
            // Most calls need little more than they use.
            let middle = too_little + (enough - too_little) / 2;
            let double = too_little as u128 * 2;
            next = if middle as u128 > double {
                double
            } else {
                middle as u128
            };
        }
        is_first = false;
        if next >= enough as u128 {
            continue;
        }
        call.transaction.gas = next as u64;
        match node.attempt(&at, &changes, &call.transaction, limits) {
            Some(Ok(trial)) if trial.success => enough = next as u64,
            _ => too_little = next as u64,
        }
    }
    Ok(quantity(enough))
}

// Access lists.

/// All that a call uses besides what it can use for free, in order.
fn to_access_list(uses: &Uses, free: &[Address], fork: Fork) -> Vec<Access> {
    let mut out: Vec<Access> = Vec::new();
    for address in &uses.addresses {
        if !free.contains(address) && !is_precompile(fork, address) {
            out.push(Access {
                address: *address,
                slots: Vec::new(),
            });
        }
    }
    for (address, slot) in &uses.slots {
        let mut i = 0;
        while i < out.len() && out[i].address != *address {
            i += 1;
        }
        if i == out.len() {
            out.push(Access {
                address: *address,
                slots: Vec::new(),
            });
        }
        out[i].slots.push(*slot);
    }
    out.sort_by_key(|access| access.address);
    out
}

fn size_of(list: &[Access]) -> usize {
    let mut size = 0;
    for access in list {
        size += 1 + access.slots.len();
    }
    size
}

/// Finds the access list with which a call would use the least gas, or at least
/// name all that it uses.
pub fn create_access_list(node: &mut Node, parameters: &[Json]) -> Answer {
    let (mut call, at, changes, fork) = read_request(node, parameters)?;
    if fork < Fork::Berlin {
        return Err(fail(-32000, "access lists only exist since Berlin"));
    }
    if call.transaction.kind == 0 {
        call.transaction.kind = 1;
    }
    let sender = call.transaction.sender;
    let nonce = match call.nonce {
        Some(nonce) => nonce,
        None => node.state(&at).ok_or(no_state())?.nonce(&sender),
    };
    let to = match call.transaction.to {
        Some(to) => to,
        None => create_address(&sender, nonce),
    };
    let mut free = vec![sender, to];
    for authorization in &call.transaction.authorizations {
        if let Some(authority) = authorization.signer() {
            free.push(authority);
        }
    }

    let mut uses = Uses::default();
    for access in &call.transaction.access_list {
        if free.contains(&access.address) {
            continue;
        }
        uses.addresses.insert(access.address);
        for slot in &access.slots {
            uses.slots.insert((access.address, *slot));
        }
    }
    let mut rounds = 0;
    loop {
        let list = to_access_list(&uses, &free, fork);
        let size = size_of(&list);
        call.transaction.access_list = list;
        let tried = node.find_uses(&at, &changes, &call.transaction, &mut uses);
        let trial = match tried {
            Some(Ok(trial)) => trial,
            Some(Err(Error::Change(error))) => return Err(change_failure(error)),
            Some(Err(error)) => {
                return Err(fail(-32000, &format!("the call can't run: {error:?}")));
            }
            None => return Err(no_state()),
        };
        // With another list it may go another way.
        rounds += 1;
        if size_of(&to_access_list(&uses, &free, fork)) != size && rounds < MOST_ROUNDS {
            continue;
        }
        let mut out = vec![
            (
                "accessList",
                show::access_list(&call.transaction.access_list),
            ),
            ("gasUsed", quantity(trial.gas_used)),
        ];
        if !trial.success {
            let text = if trial.halted {
                String::from("the call failed or ran out of gas")
            } else {
                revert_text(&trial.output)
            };
            out.push(("error", Json::Text(text)));
        }
        return Ok(object(out));
    }
}
