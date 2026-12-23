// Runs blocks by their access lists, so that their transactions run at the same time, and
// compares that with running them one after another.

use chain::{CombinedProof, Config, Error, Extras, Head, Header, decode_block, encode_block};
use evm::Accesses;
use hashes::keccak256;
use u256::ONE;

/// Enough to go by the list, also in a block with one transaction.
const THREADS: usize = 4;

/// The block with another list in its header.
fn with_list(config: &Config, block: &[u8], list: &[u8]) -> Result<Vec<u8>, Error> {
    let body = decode_block(block)?;
    let (mut header, rules) = Header::decode(&body.header, config)?;
    header.access_list_hash = keccak256(list);
    Ok(encode_block(
        &header.encode(rules.fork),
        &body.transactions,
        body.withdrawals.as_deref(),
    ))
}

/// Changes one thing in a list, and returns whether there was something to change. `place`
/// chooses the account.
fn spoil(list: &mut Accesses, way: usize, place: usize) -> bool {
    if way == 0 {
        return list
            .accounts
            .insert([0xee; 20], Default::default())
            .is_none();
    }
    let count = list.accounts.len();
    if way == 1 {
        let address = list.accounts.keys().nth(place % count).copied();
        return address.is_some_and(|address| list.accounts.remove(&address).is_some());
    }
    for (index, account) in list.accounts.values_mut().enumerate() {
        if index < place % count {
            continue;
        }
        let is_done = match way {
            2 => match account.balances.last_mut() {
                Some((_, balance)) => {
                    *balance = balance.wrapping_add(&ONE);
                    true
                }
                None => false,
            },
            3 => account.balances.pop().is_some(),
            4 => match account.nonces.last_mut() {
                Some((_, nonce)) => {
                    *nonce ^= 1;
                    true
                }
                None => false,
            },
            5 => match account.codes.last_mut() {
                Some((_, code)) => {
                    code.push(0);
                    true
                }
                None => false,
            },
            6 => match account.slots.values_mut().find(|slot| !slot.is_empty()) {
                Some(slot) => {
                    let last = slot.len() - 1;
                    slot[last].1 = slot[last].1.wrapping_add(&ONE);
                    true
                }
                None => false,
            },
            7 => match account.slots.values_mut().find(|slot| slot.is_empty()) {
                Some(slot) => {
                    slot.push((1, ONE));
                    true
                }
                None => false,
            },
            8 => account.slots.pop_last().is_some(),
            // The same value a little later.
            _ => match account.balances.last_mut() {
                Some((part, _)) => {
                    *part += 1;
                    true
                }
                None => false,
            },
        };
        if is_done {
            return true;
        }
    }
    false
}

const WAYS: usize = 10;

/// Runs a valid block by its list, which has to give the same, and then by lists with
/// something wrong, which may never work.
pub fn check(config: &Config, parent: &Head, block: &[u8]) -> Result<(), String> {
    let mut one_by_one = parent.clone();
    let wanted = one_by_one
        .advance(
            config,
            block,
            Extras {
                proof: CombinedProof::Checked,
                ..Extras::default()
            },
        )
        .map_err(|error| format!("{error:?}"))?;
    if wanted.access_list.is_empty() {
        return Ok(());
    }
    let run = |block: &[u8], list: &[u8]| {
        let mut next = parent.clone();
        let extras = Extras {
            access_list: list,
            proof: CombinedProof::Checked,
            threads: THREADS,
            ..Extras::default()
        };
        let traces = next.advance(config, block, extras)?;
        Ok((next, traces))
    };
    let (next, found) =
        run(block, &wanted.access_list).map_err(|error: Error| format!("{error:?} by its list"))?;
    if next.header.hash != one_by_one.header.hash
        || next.state.root() != one_by_one.state.root()
        || found.receipts != wanted.receipts
        || found.access_list != wanted.access_list
    {
        return Err("it is another one by its list".to_string());
    }

    let place = block.len() + wanted.access_list.len();
    let right = Accesses::decode(&wanted.access_list)
        .map_err(|error| format!("the list can't be read: {error:?}"))?;
    for way in 0..WAYS {
        let mut list = right.clone();
        if !spoil(&mut list, way, place) {
            continue;
        }
        let list = list.encode();
        let other = with_list(config, block, &list).map_err(|error| format!("{error:?}"))?;
        match run(&other, &list) {
            Err(Error::AccessListHash | Error::AccessListSize | Error::GasUsed) => (),
            Err(error) => return Err(format!("with a list spoiled in way {way}: {error:?}")),
            Ok(_) => return Err(format!("valid with a list spoiled in way {way}")),
        }
    }
    Ok(())
}
