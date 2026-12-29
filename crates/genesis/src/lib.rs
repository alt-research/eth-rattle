// Genesis files in geth's format: a network's configuration, its first header
// and its first state.

use std::collections::BTreeMap;

use chain::{Config, FIRST_BASE_FEE, Head, Header, MAINNET_DEPOSIT_CONTRACT, Rules};
use chain::{NO_BYTES, NO_OMMERS};
use evm::{Address, Fork, Hash, State};
use hashes::{keccak256, sha256};
use json::Json;
use trie::EMPTY_ROOT;
use u256::U256;

/// The forks from before the merge, by the names of their first blocks. Those that
/// only put off the growth of the difficulty change nothing else.
const OLD_FORKS: [(&str, Rules); 12] = [
    ("homesteadBlock", Rules::HOMESTEAD),
    ("eip150Block", Rules::TANGERINE),
    ("eip158Block", Rules::SPURIOUS),
    ("byzantiumBlock", Rules::BYZANTIUM),
    ("constantinopleBlock", Rules::CONSTANTINOPLE),
    ("petersburgBlock", Rules::PETERSBURG),
    ("istanbulBlock", Rules::ISTANBUL),
    ("muirGlacierBlock", Rules::MUIR_GLACIER),
    ("berlinBlock", Rules::BERLIN),
    ("londonBlock", Rules::LONDON),
    ("arrowGlacierBlock", Rules::ARROW_GLACIER),
    ("grayGlacierBlock", Rules::GRAY_GLACIER),
];

/// The forks in a configuration, by the names of their times and of their
/// entries in the blob schedule.
const FORKS: [(&str, &str, Rules); 8] = [
    ("shanghaiTime", "", Rules::SHANGHAI),
    ("cancunTime", "cancun", Rules::CANCUN),
    ("pragueTime", "prague", Rules::PRAGUE),
    ("osakaTime", "osaka", Rules::OSAKA),
    ("bpo1Time", "bpo1", Rules::BPO1),
    ("bpo2Time", "bpo2", Rules::BPO2),
    ("amsterdamTime", "amsterdam", Rules::AMSTERDAM),
    ("bogotaTime", "bogota", Rules::BOGOTA1),
];
/// Forks that aren't supported, so that the chain ends where one starts.
const LATER_FORKS: [&str; 3] = ["bpo3Time", "bpo4Time", "bpo5Time"];

/// Reads a number, which can be one in JSON, or a string in base 10 or 16.
fn to_number(value: &Json) -> Option<U256> {
    let text = match value {
        Json::Number(text) => text,
        Json::Text(text) => text,
        _ => return None,
    };
    if text.starts_with("0x") {
        let bytes = json::hex(text)?;
        if bytes.len() > 32 {
            return None;
        }
        return Some(U256::from_be_slice(&bytes));
    }
    let mut out = u256::ZERO;
    for &digit in text.as_bytes() {
        if !digit.is_ascii_digit() {
            return None;
        }
        out = out
            .checked_mul(&U256::from_u64(10))?
            .checked_add(&U256::from_u64((digit - b'0') as u64))?;
    }
    Some(out)
}

/// A member that isn't missing or null.
fn member<'a>(object: &'a Json, name: &str) -> Option<&'a Json> {
    match object.get(name) {
        Some(Json::Null) => None,
        found => found,
    }
}

fn number(object: &Json, name: &str, default: U256) -> Result<U256, String> {
    match member(object, name) {
        None => Ok(default),
        Some(value) => to_number(value).ok_or(format!("{name} isn't a number")),
    }
}

fn small(object: &Json, name: &str, default: u64) -> Result<u64, String> {
    let value = number(object, name, U256::from_u64(default))?;
    value.to_u64().ok_or(format!("{name} is too large"))
}

fn bytes(object: &Json, name: &str) -> Result<Vec<u8>, String> {
    match member(object, name) {
        None => Ok(Vec::new()),
        Some(value) => value.bytes().ok_or(format!("{name} isn't hexadecimal")),
    }
}

fn hash(object: &Json, name: &str) -> Result<Hash, String> {
    Ok(number(object, name, u256::ZERO)?.to_be_bytes())
}

fn to_address(text: &str) -> Result<Address, String> {
    let bytes = json::hex(text).unwrap_or_default();
    let mut out = [0u8; 20];
    if bytes.len() != 20 {
        return Err(format!("{text} isn't an address"));
    }
    out.copy_from_slice(&bytes);
    Ok(out)
}

const MOST_BLOBS: u64 = u32::MAX as u64;

/// Reads the forks of a network that had to wait for its merge.
fn old_forks(fields: &Json) -> Result<Vec<(u64, Rules)>, String> {
    let mut forks = vec![(0, Rules::FRONTIER)];
    let mut last = 0;
    let mut bomb_delay = 0;
    for (name, mut rules) in OLD_FORKS {
        if member(fields, name).is_none() {
            continue;
        }
        let start = small(fields, name, 0)?;
        if start < last {
            return Err(format!("{name} is before an earlier fork"));
        }
        last = start;
        // A fork that leaves out the one before it doesn't put off more than that.
        if rules.fork == Fork::Berlin {
            rules.bomb_delay = bomb_delay;
        }
        bomb_delay = rules.bomb_delay;
        forks.push((start, rules));
    }
    let spurious = small(fields, "eip158Block", 0)?;
    if small(fields, "eip155Block", spurious)? != spurious {
        return Err("eip155Block and eip158Block differ, which isn't supported".to_string());
    }
    match forks.last() {
        Some((_, rules)) if rules.fork >= Fork::London => Ok(forks),
        _ => Err("a merge without londonBlock isn't supported".to_string()),
    }
}

fn config(fields: &Json) -> Result<Config, String> {
    let mut end: Option<u64> = None;
    for name in LATER_FORKS {
        if member(fields, name).is_some() {
            let time = small(fields, name, 0)?;
            if end.is_none() || end > Some(time) {
                end = Some(time);
            }
        }
    }
    let mut forks = vec![(0, Rules::PARIS)];
    for (time, name, mut rules) in FORKS {
        if member(fields, time).is_none() {
            continue;
        }
        // Since Osaka, only the forks for blobs change these numbers (EIP-7892). The others leave
        // them as they were, unless the file says otherwise.
        if matches!(name, "osaka" | "amsterdam" | "bogota") {
            if let Some((_, before)) = forks.last() {
                if before.fork >= Fork::Cancun {
                    rules.blob_target = before.blob_target;
                    rules.blob_max = before.blob_max;
                    rules.blob_fraction = before.blob_fraction;
                }
            }
        }
        let schedule = member(fields, "blobSchedule").and_then(|all| member(all, name));
        if let Some(blobs) = schedule {
            rules.blob_target = small(blobs, "target", rules.blob_target)?;
            rules.blob_max = small(blobs, "max", rules.blob_max)?;
            rules.blob_fraction = small(blobs, "baseFeeUpdateFraction", rules.blob_fraction)?;
        }
        if rules.fork >= Fork::Cancun {
            // More blobs than this fit into no block, and their gas would be past 64 bits.
            let has_most = rules.blob_max >= rules.blob_target && rules.blob_max <= MOST_BLOBS;
            let has_any = rules.fork < Fork::Osaka || rules.blob_max > 0;
            if !has_most || !has_any || rules.blob_fraction == 0 {
                return Err(format!("the blobSchedule of {name} can't be right"));
            }
        }
        let start = small(fields, time, 0)?;
        if forks.last().is_some_and(|(last, _)| start < *last) {
            return Err(format!("{time} is before an earlier fork"));
        }
        forks.push((start, rules));
    }
    let deposit_contract = match member(fields, "depositContractAddress") {
        None => MAINNET_DEPOSIT_CONTRACT,
        Some(value) => to_address(value.text().ok_or("a bad deposit contract")?)?,
    };
    let mut other_blocks = Vec::new();
    for name in ["daoForkBlock", "mergeNetsplitBlock"] {
        if member(fields, name).is_some() {
            other_blocks.push(small(fields, name, 0)?);
        }
    }
    let terminal_difficulty = number(fields, "terminalTotalDifficulty", u256::ZERO)?;
    let mut before_merge = Vec::new();
    let mut dao_block = None;
    if !terminal_difficulty.is_zero() {
        before_merge = old_forks(fields)?;
        if matches!(member(fields, "daoForkSupport"), Some(Json::Bool(true))) {
            dao_block = Some(small(fields, "daoForkBlock", 0)?);
        }
    }
    Ok(Config {
        chain_id: small(fields, "chainId", 1)?,
        deposit_contract,
        before_merge,
        terminal_difficulty,
        dao_block,
        other_blocks,
        forks,
        end,
    })
}

fn state(accounts: &Json) -> Result<State, String> {
    let mut out = State::new();
    for (name, account) in accounts.members() {
        let mut storage = BTreeMap::new();
        if let Some(slots) = member(account, "storage") {
            for (key, value) in slots.members() {
                let key = to_number(&Json::Text(key.clone())).ok_or("a bad storage key")?;
                let value = to_number(value).ok_or("a bad storage value")?;
                if !value.is_zero() {
                    storage.insert(key, value);
                }
            }
        }
        out.insert_account(
            to_address(name)?,
            small(account, "nonce", 0)?,
            number(account, "balance", u256::ZERO)?,
            bytes(account, "code")?,
            storage,
        );
    }
    Ok(out)
}

/// The version of Bogota in a network. The file can name it as `hegotaDevnet`, for a
/// network that creates the contracts of EIP-8483 later. Otherwise the first state
/// shows it. With `eip8288`, it is the experiment with one proof for many signatures.
fn bogota(fields: &Json, state: &mut State) -> Result<Fork, String> {
    if member(fields, "eip8288Time").is_none()
        && matches!(member(fields, "eip8288"), Some(Json::Bool(true)))
    {
        return Ok(Fork::Bogota8288);
    }
    if member(fields, "hegotaDevnet").is_none() {
        return Ok(Rules::bogota_in(state).fork);
    }
    match small(fields, "hegotaDevnet", 0)? {
        0 => Ok(Fork::Bogota),
        1 => Ok(Fork::Bogota1),
        _ => Err("hegotaDevnet can only be 0 or 1".to_string()),
    }
}

/// Independent upgrades preserve the blob schedule in effect at Bogota.
/// Equal timestamps share one entry so that the fork id changes only once.
fn frame_upgrades(config: &mut Config, fields: &Json) -> Result<(), String> {
    let flag = match member(fields, "eip8288") {
        None => None,
        Some(Json::Bool(b)) => Some(*b),
        _ => return Err("eip8288 must be a boolean".into()),
    };
    let time = |name| {
        member(fields, name)
            .map(|_| small(fields, name, 0))
            .transpose()
    };
    let proof = time("eip8288Time")?;
    let gas = time("frameGasTime")?;
    if flag == Some(false) && proof.is_some() {
        return Err("eip8288Time conflicts with eip8288=false".into());
    }
    if proof.is_none() && gas.is_none() && flag != Some(true) {
        return Ok(());
    }
    let Some(&(start, rules)) = config.forks.last() else {
        return Err("missing fork schedule".into());
    };
    if !matches!(rules.fork, Fork::Bogota1 | Fork::Bogota8288) {
        return Err("the frame upgrades require bogotaTime and hegota-devnet-1".into());
    }
    let proof = proof.or_else(|| (flag == Some(true)).then_some(start));
    let mut changes: Vec<_> = [proof, gas].into_iter().flatten().collect();
    changes.sort_unstable();
    changes.dedup();
    for t in changes {
        if t < start || config.end.is_some_and(|end| t >= end) {
            return Err("frame upgrade outside the supported Bogota schedule".into());
        }
        let fork = match (
            proof.is_some_and(|at| t >= at),
            gas.is_some_and(|at| t >= at),
        ) {
            (true, true) => Fork::Bogota8288V2,
            (true, false) => Fork::Bogota8288,
            (false, true) => Fork::Bogota9000,
            (false, false) => continue,
        };
        if t == start {
            config.forks.pop();
        }
        config.forks.push((t, Rules { fork, ..rules }));
    }
    Ok(())
}

/// Reads a parsed genesis file.
pub fn read(file: &Json) -> Result<(Config, Head), String> {
    let fields = file.get("config").ok_or("no config")?;
    let mut config = config(fields)?;
    let mut state = state(file.get("alloc").ok_or("no alloc")?)?;
    let bogota = bogota(fields, &mut state)?;
    for (_, rules) in &mut config.forks {
        if rules.fork == Fork::Bogota1 {
            rules.fork = bogota;
        }
    }
    frame_upgrades(&mut config, fields)?;
    let timestamp = small(file, "timestamp", 0)?;
    let difficulty = number(file, "difficulty", u256::ZERO)?;
    let first_number = small(file, "number", 0)?;
    let rules = config
        .rules_of(first_number, timestamp, &difficulty)
        .ok_or("no fork at the start")?;
    let coinbase = number(file, "coinbase", u256::ZERO)?.to_address();
    let nonce = small(file, "nonce", 0)?;
    let state_root = state
        .commit()
        .map_err(|error| format!("the state: {error:?}"))?;
    let mut header = Header {
        hash: [0; 32],
        parent_hash: hash(file, "parentHash")?,
        ommers_hash: NO_OMMERS,
        coinbase,
        state_root,
        transactions_root: EMPTY_ROOT,
        receipts_root: EMPTY_ROOT,
        logs_bloom: vec![0; 256],
        difficulty,
        number: first_number,
        gas_limit: small(file, "gasLimit", 0)?,
        gas_used: small(file, "gasUsed", 0)?,
        timestamp,
        extra_data: bytes(file, "extraData")?,
        prev_randao: hash(file, "mixHash")?,
        nonce: nonce.to_be_bytes().to_vec(),
        base_fee: u256::ZERO,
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
    if rules.fork >= Fork::London {
        header.base_fee = number(file, "baseFeePerGas", U256::from_u64(FIRST_BASE_FEE))?;
    }
    if rules.fork >= Fork::Shanghai {
        header.withdrawals_root = EMPTY_ROOT;
    }
    if rules.fork >= Fork::Cancun {
        header.blob_gas_used = small(file, "blobGasUsed", 0)?;
        header.excess_blob_gas = small(file, "excessBlobGas", 0)?;
        header.parent_beacon_root = hash(file, "parentBeaconBlockRoot")?;
    }
    if rules.fork >= Fork::Prague {
        header.requests_hash = sha256(&[]);
    }
    if rules.fork >= Fork::Amsterdam {
        // The hash of an empty list.
        header.access_list_hash = NO_OMMERS;
        header.slot_number = small(file, "slotNumber", 0)?;
    }
    if rules.fork >= Fork::Bogota8288 {
        header.combined_proof_hash = NO_BYTES;
        header.left_out_hash = NO_BYTES;
    }
    header.hash = keccak256(&header.encode(rules.fork));
    Ok((config, Head::new(header, state)))
}
