// Transactions that wait for a block. They come from this node's users and from
// other nodes. Their blobs are kept apart.

use std::collections::BTreeMap;

use chain::{BLOB_CAP, BLOB_GAS, Config, Header, Rules, Transaction};
use chain::{check_alone, payload_hash, transaction_hash};
use evm::{Address, Fork, Hash, State};
use u256::U256;

use crate::blobs::{Blobs, Sidecar, join, split, wants_cells};

const MOST_TRANSACTIONS: usize = 4096;
/// How far ahead of its account's nonce a transaction may be.
const MOST_AHEAD: u64 = 64;
/// Without its blobs.
const MOST_BYTES: usize = 128 * 1024;
/// The gas of the signatures that are checked before a transaction with frames may
/// wait here. EIP-8141 lets nodes pass on no transaction with more.
const MOST_VERIFY_GAS: u64 = 100_000;
/// How many transactions with blobs an account may have here.
const MOST_WITH_BLOBS: usize = 16;
/// For how many blocks the blobs of a transaction stay after it has been in one,
/// in case that this one leaves the chain.
const KEPT_BLOCKS: u64 = 64;

struct Waiting {
    raw: Vec<u8>,
    hash: Hash,
    /// What other nodes call it.
    payload_hash: Hash,
    tip: U256,
    max_fee: U256,
    /// The highest price of blob gas, or for frames the highest fee for everything.
    /// There is none without blobs.
    max_blob_fee: Option<U256>,
}

impl Waiting {
    /// Whether this offers enough to take the place of another one. Blobs are a
    /// lot of work for everybody, so those that have some need twice the price.
    fn is_worth_more(&self, old: &Waiting) -> bool {
        if self.max_fee < old.max_fee || self.tip <= old.tip {
            return false;
        }
        if self.max_blob_fee.is_none() && old.max_blob_fee.is_none() {
            return true;
        }
        if let (Some(new), Some(old)) = (&self.max_blob_fee, &old.max_blob_fee) {
            if !is_twice(new, old) {
                return false;
            }
        }
        is_twice(&self.max_fee, &old.max_fee) && is_twice(&self.tip, &old.tip)
    }
}

/// Whether a price is at least twice another one, or the highest there is.
fn is_twice(new: &U256, old: &U256) -> bool {
    match old.checked_add(old) {
        Some(least) => *new >= least,
        None => *new == u256::MAX,
    }
}

/// The most that a transaction without frames can cost its sender.
fn most_cost(transaction: &Transaction) -> Option<U256> {
    let gas = U256::from_u64(transaction.gas);
    let blob_gas = U256::from_u64(BLOB_GAS * transaction.blob_hashes.len() as u64);
    let fee = transaction.max_fee.checked_mul(&gas)?;
    fee.checked_add(&transaction.max_blob_fee.checked_mul(&blob_gas)?)?
        .checked_add(&transaction.value)
}

/// What a transaction with blobs has to fulfil besides.
fn check_blobs(rules: &Rules, transaction: &Transaction, blobs: &Sidecar) -> Result<(), String> {
    let most = if rules.fork >= Fork::Osaka {
        BLOB_CAP
    } else {
        rules.blob_max as usize
    };
    if transaction.blob_hashes.len() > most {
        return Err(String::from("too many blobs"));
    }
    if transaction.kind == 3 && transaction.max_blob_fee.is_zero() {
        return Err(String::from("the price for blobs is too low"));
    }
    // A block could never have it.
    if let Err(error) = check_alone(rules, transaction) {
        return Err(format!("not a valid transaction: {error:?}"));
    }
    if blobs.has_cells() != wants_cells(rules.fork) {
        return Err(String::from("the blobs have proofs for another fork"));
    }
    if blobs.hashes() != transaction.blob_hashes {
        return Err(String::from("the blobs have other hashes"));
    }
    Ok(())
}

/// Whether none of the signatures in frames is wrong, as far as they are checked here.
/// Otherwise a copy with a wrong one could take the place of the right one, as both can
/// have the same hash.
fn has_right_signatures(transaction: &mut Transaction, fork: Fork) -> bool {
    let frames = match &mut transaction.frames {
        Some(frames) => frames,
        None => return true,
    };
    let mut left = MOST_VERIFY_GAS;
    frames.check_proofs(fork, |gas| {
        if gas > left {
            return false;
        }
        left -= gas;
        true
    });
    for frame in &frames.frames {
        if frame.is_proved == Some(false) {
            return false;
        }
    }
    true
}

#[derive(Default)]
pub struct Pool {
    /// By the sender and the nonce.
    waiting: BTreeMap<(Address, u64), Waiting>,
    /// How many transactions it has ever taken.
    pub taken: u64,
    /// Those of the transactions that wait, and of some that don't any more.
    blobs: Blobs,
}

impl Pool {
    pub fn new() -> Pool {
        Pool {
            waiting: BTreeMap::new(),
            taken: 0,
            blobs: Blobs::default(),
        }
    }

    pub fn len(&self) -> usize {
        self.waiting.len()
    }

    pub fn is_empty(&self) -> bool {
        self.waiting.is_empty() && self.blobs.is_empty()
    }

    /// A blob by its hash, as its place in the blobs of a transaction.
    pub fn blob(&self, hash: &Hash, with_cells: bool) -> Option<(&Sidecar, usize)> {
        self.blobs.find(hash, with_cells)
    }

    /// The blobs of all these transactions, in their order.
    pub fn blobs_of(&self, transactions: &[Vec<u8>], fork: Fork) -> Sidecar {
        let mut all = Sidecar::default();
        for raw in transactions {
            if let Some(blobs) = self.blobs.of(&transaction_hash(raw, fork)) {
                all.blobs.extend_from_slice(&blobs.blobs);
                all.commitments.extend_from_slice(&blobs.commitments);
                all.proofs.extend_from_slice(&blobs.proofs);
            }
        }
        all
    }

    /// The transaction with this hash.
    pub fn find(&self, hash: &Hash) -> Option<&[u8]> {
        for waiting in self.waiting.values() {
            if waiting.hash == *hash {
                return Some(&waiting.raw);
            }
        }
        None
    }

    /// The one that other nodes call this, as they send it to each other, which is
    /// with its blobs.
    pub fn find_whole(&self, payload_hash: &Hash) -> Option<Vec<u8>> {
        let waiting = self.find_payload(payload_hash)?;
        Some(match self.blobs.of(&waiting.hash) {
            Some(blobs) => join(&waiting.raw, blobs),
            None => waiting.raw.to_vec(),
        })
    }

    fn find_payload(&self, payload_hash: &Hash) -> Option<&Waiting> {
        let mut waiting = self.waiting.values();
        waiting.find(|waiting| waiting.payload_hash == *payload_hash)
    }

    /// Whether the one that other nodes call this is here.
    pub fn has_payload(&self, payload_hash: &Hash) -> bool {
        self.find_payload(payload_hash).is_some()
    }

    /// What other nodes call the transaction with this hash.
    pub fn payload_hash(&self, hash: &Hash) -> Option<Hash> {
        for waiting in self.waiting.values() {
            if waiting.hash == *hash {
                return Some(waiting.payload_hash);
            }
        }
        None
    }

    /// The first nonce from this one on that no transaction of the account has.
    pub fn next_nonce(&self, sender: &Address, nonce: u64) -> u64 {
        let mut next = nonce;
        while self.waiting.contains_key(&(*sender, next)) {
            next += 1;
        }
        next
    }

    /// Takes a transaction, or says why not. `state` is the one after `head`. One
    /// with blobs has to come together with them, unless they are still here. If only
    /// a check of their proofs is missing, this returns nothing: that takes long, and
    /// doesn't need the pool.
    pub fn add(
        &mut self,
        config: &Config,
        head: &Header,
        state: &mut State,
        raw: &[u8],
        are_checked: bool,
    ) -> Result<Option<Hash>, String> {
        let (raw, sent) = split(raw).map_err(|error| format!("not a transaction: {error:?}"))?;
        if raw.len() > MOST_BYTES {
            return Err(String::from("the transaction is too long"));
        }
        let rules = match config.rules_at(head.timestamp) {
            Some(rules) => rules,
            None => return Err(String::from("no fork is known for this time")),
        };
        let mut transaction = Transaction::decode(&raw, rules.fork)
            .map_err(|error| format!("not a transaction: {error:?}"))?;
        if transaction.kind == 4 && rules.fork < Fork::Prague
            || transaction.kind == 6 && rules.fork < Fork::Bogota
        {
            return Err(String::from("this type of transaction isn't in force yet"));
        }
        let hash = transaction_hash(&raw, rules.fork);
        let has_blobs = transaction.kind == 3 || !transaction.blob_hashes.is_empty();
        if has_blobs {
            match sent.as_ref().or(self.blobs.of(&hash)) {
                Some(blobs) => check_blobs(&rules, &transaction, blobs)?,
                None => return Err(String::from("the transaction came without its blobs")),
            }
        } else if sent.is_some() {
            return Err(String::from("the transaction has no blobs"));
        }
        if let Some(id) = transaction.chain_id {
            if id != config.chain_id {
                return Err(String::from("the transaction is for another chain"));
            }
        }
        if transaction.gas > head.gas_limit {
            return Err(String::from("the gas limit is above the block's"));
        }
        let nonce = state.nonce(&transaction.sender);
        if transaction.nonce < nonce {
            return Err(String::from("nonce too low"));
        }
        if transaction.nonce - nonce > MOST_AHEAD {
            return Err(String::from("nonce too high"));
        }
        // Somebody else may pay for frames.
        if transaction.frames.is_none() {
            match most_cost(&transaction) {
                Some(cost) if cost <= state.balance(&transaction.sender) => (),
                _ => return Err(String::from("insufficient funds for gas * price + value")),
            }
        }
        // The fee of frames has a limit only for all of their gas. Whether it is
        // enough shows when a block is made.
        let (tip, max_fee, max_blob_fee) = match &transaction.frames {
            Some(frames) => (frames.max_priority_fee, u256::MAX, frames.max_fee),
            None => (
                transaction.max_priority_fee,
                transaction.max_fee,
                transaction.max_blob_fee,
            ),
        };
        let new = Waiting {
            hash,
            payload_hash: payload_hash(&raw, rules.fork),
            raw,
            tip,
            max_fee,
            max_blob_fee: if has_blobs { Some(max_blob_fee) } else { None },
        };
        let key = (transaction.sender, transaction.nonce);
        match self.waiting.get(&key) {
            Some(old) if old.hash == new.hash => return Ok(Some(hash)),
            Some(old) if !new.is_worth_more(old) => {
                return Err(String::from("replacement transaction underpriced"));
            }
            Some(_) => (),
            None if self.waiting.len() >= MOST_TRANSACTIONS => {
                return Err(String::from("too many transactions are waiting"));
            }
            None => (),
        }
        if !has_right_signatures(&mut transaction, rules.fork) {
            return Err(String::from(
                "not a valid transaction: a signature is wrong",
            ));
        }
        if has_blobs && !self.add_blobs(&key, hash, sent, are_checked)? {
            return Ok(None);
        }
        self.taken += 1;
        if let Some(old) = self.waiting.insert(key, new) {
            self.blobs.remove(&old.hash);
        }
        Ok(Some(hash))
    }

    /// Keeps the blobs of a transaction that is about to wait. Returns whether they
    /// are here, or their proofs have to be checked first.
    fn add_blobs(
        &mut self,
        key: &(Address, u64),
        transaction: Hash,
        sent: Option<Sidecar>,
        are_checked: bool,
    ) -> Result<bool, String> {
        let mut count = 0;
        for ((sender, nonce), waiting) in self.waiting.range((key.0, 0)..=(key.0, u64::MAX)) {
            if waiting.max_blob_fee.is_some() && (*sender, *nonce) != *key {
                count += 1;
            }
        }
        if count >= MOST_WITH_BLOBS {
            return Err(String::from("too many blob transactions of this account"));
        }
        // If they are still here, they have been checked. Those from before Osaka
        // need to come again with other proofs.
        if let Some(kept) = self.blobs.of(&transaction) {
            let is_same = match &sent {
                Some(sent) => sent.has_cells() == kept.has_cells(),
                None => true,
            };
            if is_same {
                self.blobs.mark(&transaction, None);
                return Ok(true);
            }
        }
        let sent = sent.ok_or(String::from("the transaction came without its blobs"))?;
        if !self.blobs.has_room(&sent) {
            return Err(String::from("too many blobs are waiting"));
        }
        if are_checked {
            self.blobs.add(transaction, sent);
        }
        Ok(are_checked)
    }

    /// All transactions with their senders and nonces, and whether one before them
    /// is missing.
    pub fn content(&self, state: &mut State) -> Vec<(Address, u64, bool, Vec<u8>)> {
        let mut out = Vec::with_capacity(self.waiting.len());
        let mut sender = None;
        let mut next = 0;
        for (key, waiting) in &self.waiting {
            if sender != Some(key.0) {
                sender = Some(key.0);
                next = state.nonce(&key.0);
            }
            let is_next = key.1 == next;
            if is_next {
                next += 1;
            }
            out.push((key.0, key.1, !is_next, waiting.raw.clone()));
        }
        out
    }

    /// Drops the transactions whose nonces have been used, and those whose blobs
    /// have proofs for an older fork. `state` is the one after `head`.
    pub fn clean(&mut self, head: &Header, fork: Fork, state: &mut State) {
        let mut old = Vec::new();
        for (key, waiting) in &self.waiting {
            let is_usable = match self.blobs.of(&waiting.hash) {
                Some(blobs) => blobs.has_cells() == wants_cells(fork),
                None => waiting.max_blob_fee.is_none(),
            };
            if key.1 < state.nonce(&key.0) || !is_usable {
                old.push(*key);
            }
        }
        for key in old {
            if let Some(waiting) = self.waiting.remove(&key) {
                self.blobs.mark(&waiting.hash, Some(head.number));
            }
        }
        self.blobs.forget(head.number.saturating_sub(KEPT_BLOCKS));
    }

    /// The transactions in the order in which they should go into a block: the
    /// highest tip first, but each sender's own by their nonces. Blobs need the
    /// proofs that the block's fork wants.
    pub fn best(&self, state: &mut State, base_fee: &U256, fork: Fork) -> Vec<Vec<u8>> {
        // The next one of each sender, by its tip.
        let mut next: BTreeMap<(U256, Address), u64> = BTreeMap::new();
        let mut last = None;
        for key in self.waiting.keys() {
            if last != Some(key.0) {
                last = Some(key.0);
                let nonce = state.nonce(&key.0);
                if let Some(tip) = self.tip_of(&key.0, nonce, base_fee, fork) {
                    next.insert((tip, key.0), nonce);
                }
            }
        }
        let mut out = Vec::new();
        while let Some(((_, sender), nonce)) = next.pop_last() {
            out.push(self.waiting[&(sender, nonce)].raw.clone());
            if let Some(tip) = self.tip_of(&sender, nonce + 1, base_fee, fork) {
                next.insert((tip, sender), nonce + 1);
            }
        }
        out
    }

    /// What the coinbase gets for each unit of gas, if the transaction is here,
    /// with the right blobs, and its fee is enough.
    fn tip_of(&self, sender: &Address, nonce: u64, base_fee: &U256, fork: Fork) -> Option<U256> {
        let waiting = self.waiting.get(&(*sender, nonce))?;
        if waiting.max_blob_fee.is_some()
            && self.blobs.of(&waiting.hash)?.has_cells() != wants_cells(fork)
        {
            return None;
        }
        let room = waiting.max_fee.checked_sub(base_fee)?;
        if room < waiting.tip {
            Some(room)
        } else {
            Some(waiting.tip)
        }
    }
}
