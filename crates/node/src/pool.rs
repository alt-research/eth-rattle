// Transactions that wait for a block. They come only from this node's users,
// since it has no peers.

use std::collections::BTreeMap;

use chain::{Config, Header, Transaction, transaction_hash};
use evm::{Address, Fork, Hash, State};
use u256::U256;

const MOST_TRANSACTIONS: usize = 4096;
/// How far ahead of its account's nonce a transaction may be.
const MOST_AHEAD: u64 = 64;
const MOST_BYTES: usize = 128 * 1024;

struct Waiting {
    raw: Vec<u8>,
    hash: Hash,
    tip: U256,
    max_fee: U256,
}

#[derive(Default)]
pub struct Pool {
    /// By the sender and the nonce.
    waiting: BTreeMap<(Address, u64), Waiting>,
}

impl Pool {
    pub fn new() -> Pool {
        Pool {
            waiting: BTreeMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.waiting.len()
    }

    pub fn is_empty(&self) -> bool {
        self.waiting.is_empty()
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

    /// The first nonce from this one on that no transaction of the account has.
    pub fn next_nonce(&self, sender: &Address, nonce: u64) -> u64 {
        let mut next = nonce;
        while self.waiting.contains_key(&(*sender, next)) {
            next += 1;
        }
        next
    }

    /// Takes a transaction, or says why not. `state` is the one after `head`.
    pub fn add(
        &mut self,
        config: &Config,
        head: &Header,
        state: &mut State,
        raw: Vec<u8>,
    ) -> Result<Hash, String> {
        if raw.len() > MOST_BYTES {
            return Err(String::from("the transaction is too long"));
        }
        let rules = match config.rules_at(head.timestamp) {
            Some(rules) => rules,
            None => return Err(String::from("no fork is known for this time")),
        };
        let transaction = Transaction::decode(&raw, rules.fork)
            .map_err(|error| format!("not a transaction: {error:?}"))?;
        if transaction.kind == 4 && rules.fork < Fork::Prague
            || transaction.kind == 6 && rules.fork < Fork::Bogota
        {
            return Err(String::from("this type of transaction isn't in force yet"));
        }
        if !transaction.blob_hashes.is_empty() {
            return Err(String::from("blobs aren't supported"));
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
            let gas = U256::from_u64(transaction.gas);
            let fee = transaction.max_fee.checked_mul(&gas);
            let cost = fee.and_then(|fee| fee.checked_add(&transaction.value));
            match cost {
                Some(cost) if cost <= state.balance(&transaction.sender) => (),
                _ => return Err(String::from("insufficient funds for gas * price + value")),
            }
        }
        // The fee of frames has a limit only for all of their gas. Whether it is
        // enough shows when a block is made.
        let (tip, max_fee) = match &transaction.frames {
            Some(frames) => (frames.max_priority_fee, u256::MAX),
            None => (transaction.max_priority_fee, transaction.max_fee),
        };
        let new = Waiting {
            hash: transaction_hash(&raw, rules.fork),
            raw,
            tip,
            max_fee,
        };
        let key = (transaction.sender, transaction.nonce);
        match self.waiting.get(&key) {
            Some(old) if old.hash == new.hash => return Ok(new.hash),
            Some(old) if new.max_fee < old.max_fee || new.tip <= old.tip => {
                return Err(String::from("replacement transaction underpriced"));
            }
            Some(_) => (),
            None if self.waiting.len() >= MOST_TRANSACTIONS => {
                return Err(String::from("too many transactions are waiting"));
            }
            None => (),
        }
        let hash = new.hash;
        self.waiting.insert(key, new);
        Ok(hash)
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

    /// Drops the transactions whose nonces have been used.
    pub fn clean(&mut self, state: &mut State) {
        let mut old = Vec::new();
        for key in self.waiting.keys() {
            if key.1 < state.nonce(&key.0) {
                old.push(*key);
            }
        }
        for key in old {
            self.waiting.remove(&key);
        }
    }

    /// The transactions in the order in which they should go into a block: the
    /// highest tip first, but each sender's own by their nonces.
    pub fn best(&self, state: &mut State, base_fee: &U256) -> Vec<Vec<u8>> {
        // The next one of each sender, by its tip.
        let mut next: BTreeMap<(U256, Address), u64> = BTreeMap::new();
        let mut last = None;
        for key in self.waiting.keys() {
            if last != Some(key.0) {
                last = Some(key.0);
                let nonce = state.nonce(&key.0);
                if let Some(tip) = self.tip_of(&key.0, nonce, base_fee) {
                    next.insert((tip, key.0), nonce);
                }
            }
        }
        let mut out = Vec::new();
        while let Some(((_, sender), nonce)) = next.pop_last() {
            out.push(self.waiting[&(sender, nonce)].raw.clone());
            if let Some(tip) = self.tip_of(&sender, nonce + 1, base_fee) {
                next.insert((tip, sender), nonce + 1);
            }
        }
        out
    }

    /// What the coinbase gets for each unit of gas, if the transaction is here
    /// and its fee is enough.
    fn tip_of(&self, sender: &Address, nonce: u64, base_fee: &U256) -> Option<U256> {
        let waiting = self.waiting.get(&(*sender, nonce))?;
        let room = waiting.max_fee.checked_sub(base_fee)?;
        if room < waiting.tip {
            Some(room)
        } else {
            Some(waiting.tip)
        }
    }
}
