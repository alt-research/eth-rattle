// Transactions that wait for a block. They come from this node's users and from
// other nodes. Their blobs are kept apart.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use chain::{BLOB_CAP, BLOB_GAS, Config, Header, Rules, Seen, Transaction};
use chain::{check_alone, most_frame_gas, next_base_fee, transaction_hash};
use evm::{
    APPROVE_EXECUTION, APPROVE_SCOPE, ATOMIC_BATCH, Address, Block, EMPTY_CODE_HASH, Fork,
    FrameTransaction, Hash, SENDER, State, VERIFY, delegated_to, validate_prefix,
};
use threads::Bell;
use u256::U256;

use crate::blobs::{Blobs, Sidecar, join, wants_cells};
use crate::offer::Offer;

const MOST_TRANSACTIONS: usize = 4096;
/// How long all of them may be together, without blobs.
const MOST_IN_ALL: usize = 128 << 20;
/// Whether somebody still pays for frames can change with any block, for less than with
/// others. So they can't have all the room.
const MOST_WITH_FRAMES: usize = 1024;
/// When there is no room for a better one, so many of the worst go at once. To find them
/// takes a look at all.
const DROPPED_AT_ONCE: usize = 64;
/// For how many seconds one may wait that no block could have.
const MOST_WAIT: u64 = 3 * 3600;
/// How far ahead of its account's nonce a transaction may be, unless all before it are
/// here. If there is no room for all, those that are further ahead have to go first.
const MOST_AHEAD: u64 = 64;
/// Without its blobs.
pub(crate) const MOST_BYTES: usize = 128 * 1024;
/// The gas of everything that runs before a transaction with frames may wait here, until
/// somebody has agreed to pay. The higher limit only applies to private submissions.
fn most_verify_gas(fork: Fork) -> u64 {
    if fork >= Fork::Bogota8288 {
        300_000
    } else {
        100_000
    }
}

const PRIVATE_PREFIX: &str = "frame transaction does not satisfy public pool policy";
const PUBLIC_VERIFY_GAS: u64 = 100_000;
const MOST_VERIFY_STATE_GAS: u64 = 500_000;

const NEW_RULES: &str = "the rules have just changed";
const TOO_EARLY: &str = "nonce too high";
const TOO_POOR: &str = "insufficient funds for gas * price + value";
const ONE_AT_A_TIME: &str = "an account that delegates can have only one transaction waiting";
const IS_RESERVED: &str = "it delegates an account that has several transactions waiting";
const ONE_WITH_FRAMES: &str = "an account can have only one transaction with frames waiting";
const FRAME_QUEUE: &str = "a contract wallet needs consecutive transactions within its queue limit";
const NO_PAYER: &str = "nobody agrees to pay for the frames";

/// Whether a transaction that was refused for this reason may be taken a moment later.
pub fn may_pass(reason: &str) -> bool {
    [
        NEW_RULES,
        PRIVATE_PREFIX,
        TOO_EARLY,
        TOO_POOR,
        ONE_AT_A_TIME,
        IS_RESERVED,
        ONE_WITH_FRAMES,
        FRAME_QUEUE,
    ]
    .contains(&reason)
}

/// How many transactions with blobs an account may have here.
const MOST_WITH_BLOBS: usize = 16;
/// Bound how much work one contract wallet can invalidate on an EIP-8288 network.
const MOST_WALLET_FRAMES: u64 = 16;
/// For how many blocks the blobs of a transaction stay after it has been in one,
/// in case that this one leaves the chain.
const KEPT_BLOCKS: u64 = 64;

struct Waiting {
    // Includes the sidecar. Replaying pool announcements must not copy blobs.
    wire_size: usize,
    raw: Vec<u8>,
    hash: Hash,
    /// What other nodes call it.
    payload_hash: Hash,
    /// The hash of all its bytes.
    whole: Hash,
    tip: U256,
    max_fee: U256,
    /// The highest price of blob gas, or for frames the highest fee for everything.
    /// There is none without blobs.
    max_blob_fee: Option<U256>,
    has_frames: bool,
    /// A private builder transaction is never announced or served by payload hash.
    public: bool,
    /// Immutable protocol proofs were checked for these rules on admission.
    admitted_at: Fork,
    frame_fee: Option<U256>,
    /// The most that its sender can have to pay.
    cost: U256,
    /// Somebody else who pays for its frames, and how much that can be.
    payer: Option<(Address, U256)>,
    /// The accounts that it delegates, with the nonces that they have to have for that.
    authorities: Vec<(Address, u64)>,
    /// The time of the head when it came.
    since: u64,
    /// How many came before it.
    order: u64,
}

impl Waiting {
    fn announcement(&self) -> Option<(u8, usize, Hash)> {
        let kind = if self.raw[0] < 0xc0 { self.raw[0] } else { 0 };
        self.public
            .then_some((kind, self.wire_size, self.payload_hash))
    }

    /// Whether this offers enough to take the place of another one, so that others don't
    /// get many almost for nothing. Blobs are a lot of work for everybody, so those that
    /// have some need twice the price.
    fn is_worth_more(&self, old: &Waiting) -> bool {
        let mut tenths = 11;
        if self.max_blob_fee.is_some() || old.max_blob_fee.is_some() {
            tenths = 20;
        }
        if let (Some(new), Some(old)) = (&self.max_blob_fee, &old.max_blob_fee) {
            if !is_more(new, old, tenths) {
                return false;
            }
        }
        let (new_fee, old_fee) = match (&self.frame_fee, &old.frame_fee) {
            (Some(a), Some(b)) => (a, b),
            _ => (&self.max_fee, &old.max_fee),
        };
        is_more(new_fee, old_fee, tenths) && is_more(&self.tip, &old.tip, tenths)
    }
}

/// Whether a price is at least so many tenths of another one, or the highest there is.
fn is_more(new: &U256, old: &U256, tenths: u64) -> bool {
    let new_tenths = new.checked_mul(&U256::from_u64(10));
    match (new_tenths, old.checked_mul(&U256::from_u64(tenths))) {
        (Some(new), Some(least)) => new >= least,
        (None, Some(_)) => true,
        (_, None) => *new == u256::MAX,
    }
}

/// How much a transaction is worth to the pool, where the last kind is the best.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Rank {
    /// No block could have it now, since one before it is missing, or its sender doesn't
    /// have enough.
    Stuck,
    /// Its sender has many before it.
    Many,
    /// It offers less than the next block wants. This is how much.
    Cheap(U256),
    /// What the next block's maker would get for each unit of gas.
    Good(U256),
}

/// What the next block wants for a unit of gas.
struct Prices {
    gas: U256,
    blob_gas: U256,
}

impl Prices {
    fn after(head: &Header, rules: &Rules) -> Prices {
        let gas = next_base_fee(head).unwrap_or(head.base_fee);
        let excess =
            rules.excess_blob_gas(head.excess_blob_gas, head.blob_gas_used, &head.base_fee);
        Prices {
            gas,
            blob_gas: rules.blob_base_fee(excess),
        }
    }

    /// The rank of one if all before it are fine.
    fn rank(&self, waiting: &Waiting) -> Rank {
        if let (Some(fee), false) = (&waiting.max_blob_fee, waiting.has_frames) {
            if *fee < self.blob_gas {
                return Rank::Cheap(waiting.max_fee);
            }
        }
        match waiting.max_fee.checked_sub(&self.gas) {
            None => Rank::Cheap(waiting.max_fee),
            Some(room) if room < waiting.tip => Rank::Good(room),
            Some(_) => Rank::Good(waiting.tip),
        }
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

/// Whether a block could have it at all.
fn check(rules: &Rules, transaction: &Transaction) -> Result<(), String> {
    match check_alone(rules, transaction) {
        Ok(_) => Ok(()),
        Err(error) => Err(format!("not a valid transaction: {error:?}")),
    }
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
    check(rules, transaction)?;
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
pub(crate) fn has_right_signatures(transaction: &mut Transaction, fork: Fork) -> bool {
    let frames = match &mut transaction.frames {
        Some(frames) => frames,
        None => return true,
    };
    let mut left = most_verify_gas(fork);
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

const EXPIRY_CODE: &[u8] = &[
    0x60, 0x08, 0x36, 0x14, 0x60, 0x0a, 0x57, 0x5f, 0x5f, 0xfd, 0x5b, 0x5f, 0x35, 0x60, 0xc0, 0x1c,
    0x42, 0x11, 0x60, 0x16, 0x57, 0x00, 0x5b, 0x5f, 0x5f, 0xfd,
];
const FACTORY: Address = [
    0x4e, 0x59, 0xb4, 0x48, 0x47, 0xb3, 0x79, 0x57, 0x85, 0x88, 0x92, 0x0c, 0xa7, 0x8f, 0xbf, 0x26,
    0xc0, 0xb4, 0x95, 0x6c,
];
const FACTORY_CODE: &[u8] = &[
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xe0, 0x36, 0x01, 0x60, 0x00, 0x81, 0x60, 0x20, 0x82, 0x37, 0x80, 0x35, 0x82, 0x82, 0x34, 0xf5,
    0x80, 0x15, 0x15, 0x60, 0x39, 0x57, 0x81, 0x82, 0xfd, 0x5b, 0x80, 0x82, 0x52, 0x50, 0x50, 0x50,
    0x60, 0x14, 0x60, 0x0c, 0xf3,
];

/// Public admission follows the prefix grammar in EIP-8141. The optional
/// expiry check comes before any optional deployment.
pub(crate) fn public_prefix(tx: &FrameTransaction) -> bool {
    let (mut gas, mut state) = (0u64, 0u64);
    let (mut expiry, mut deploy, mut approved) = (false, false, false);
    for frame in &tx.frames {
        if approved {
            if frame.mode == VERIFY || frame.mode == evm::PROOF {
                return false;
            }
            continue;
        }
        gas = gas.saturating_add(frame.gas);
        state = state.saturating_add(frame.state_gas);
        if gas > PUBLIC_VERIFY_GAS || state > MOST_VERIFY_STATE_GAS {
            return false;
        }
        match frame.mode {
            evm::PROOF
                if !expiry
                    && !deploy
                    && frame.flags == 0
                    && evm::is_signature_verifier(&frame.to.unwrap_or(tx.sender)) => {}
            VERIFY
                if !expiry
                    && !deploy
                    && frame.to == Some(chain::EXPIRY_VERIFIER)
                    && frame.flags == 0
                    && frame.data.len() == 8
                    && frame.state_gas == 0 =>
            {
                expiry = true
            }
            0 if !deploy
                && tx.nonce == 0
                && frame.flags == 0
                && frame.to == Some(FACTORY)
                && frame.data.len() >= 32 =>
            {
                let mut bytes = vec![0xff];
                bytes.extend_from_slice(&FACTORY);
                bytes.extend_from_slice(&frame.data[..32]);
                bytes.extend_from_slice(&hashes::keccak256(&frame.data[32..]));
                if hashes::keccak256(&bytes)[12..] != tx.sender {
                    return false;
                }
                deploy = true;
            }
            VERIFY
                if frame.flags == APPROVE_SCOPE && frame.to.unwrap_or(tx.sender) == tx.sender =>
            {
                approved = true
            }
            _ => return false,
        }
    }
    approved
}

fn public_state(tx: &FrameTransaction, state: &mut State, fork: Fork, now: u64) -> bool {
    if state.balance(&tx.sender) < tx.max_fee {
        return false;
    }
    for frame in &tx.frames {
        if frame.mode == VERIFY && frame.flags == APPROVE_SCOPE {
            break;
        }
        if frame.mode == evm::PROOF {
            continue;
        }
        if frame.mode == VERIFY {
            let Ok(bytes) = frame.data.as_slice().try_into() else {
                return false;
            };
            let code = state.code_of(&chain::EXPIRY_VERIFIER);
            if state.code(code).bytes.as_slice() != EXPIRY_CODE || now > u64::from_be_bytes(bytes) {
                return false;
            }
        } else {
            let code = state.code_of(&FACTORY);
            if state.code(code).bytes.as_slice() != FACTORY_CODE
                || state.code_hash(&tx.sender) != EMPTY_CODE_HASH
            {
                return false;
            }
        }
    }
    let code = state.code_of(&tx.sender);
    if FrameTransaction::uses_protocol_default(fork, &state.code(code).bytes) {
        return true;
    }
    if let Some(target) = delegated_to(fork, &state.code(code).bytes) {
        let code = state.code_of(&target);
        let bytes = &state.code(code).bytes;
        if bytes.is_empty() || delegated_to(fork, bytes).is_some() {
            return false;
        }
    }
    true
}

fn within_budget(fork: Fork, frames: &FrameTransaction) -> bool {
    let (mut gas, mut state) = (0u64, 0u64);
    for (index, frame) in frames.frames.iter().enumerate() {
        if frame.mode == SENDER || frame.flags & ATOMIC_BATCH != 0 {
            return false;
        }
        gas = gas.saturating_add(frame.gas);
        state = state.saturating_add(frame.state_gas);
        if frame.mode == VERIFY && frame.flags & APPROVE_SCOPE & !APPROVE_EXECUTION != 0 {
            return gas <= most_verify_gas(fork)
                && state <= MOST_VERIFY_STATE_GAS
                && !frames.frames[index + 1..]
                    .iter()
                    .any(|tail| tail.mode == VERIFY);
        }
    }
    false
}

/// Finds out who would pay for frames in the next block. Anybody can write any sender into
/// such a transaction, and only its frames tell whether that account wants it.
fn find_payer(
    config: &Config,
    head: &Header,
    fork: Fork,
    prices: &Prices,
    state: &mut State,
    transaction: &Transaction,
    public: bool,
) -> Option<Address> {
    let frames = transaction.frames.as_ref()?;
    if !within_budget(fork, frames)
        || (public && !public_state(frames, state, fork, head.timestamp))
    {
        return None;
    }
    let block = Block {
        chain_id: config.chain_id,
        number: head.number.saturating_add(1),
        timestamp: if public {
            head.timestamp
        } else {
            head.timestamp.saturating_add(1)
        },
        coinbase: head.coinbase,
        gas_limit: head.gas_limit,
        base_fee: prices.gas,
        prev_randao: head.prev_randao,
        blob_base_fee: prices.blob_gas,
        slot_number: head.slot_number.saturating_add(1),
        hashes: Vec::new(),
        has_all_hashes: true,
    };
    let common = evm::Transaction {
        origin: transaction.sender,
        gas_price: prices.gas,
        blob_hashes: transaction.blob_hashes.clone(),
    };
    let result = validate_prefix(state, &block, fork, frames, &common, public);
    let payer = state
        .approval()
        .payer
        .filter(|payer| !public || (*payer == transaction.sender && state.approval().execution));
    state.drop_transaction();
    match result {
        Ok(_) => payer,
        Err(_) => None,
    }
}

/// Where the blobs of a new transaction are.
enum Place {
    /// In the pool, with the right proofs.
    Kept,
    New(Sidecar),
}

#[derive(Default)]
pub struct Pool {
    /// By the sender and the nonce.
    waiting: BTreeMap<(Address, u64), Waiting>,
    /// How long these are together, and how many of them have frames.
    size: usize,
    with_frames: usize,
    /// When one found no room last, the lowest rank of those that had it. The second is the
    /// same for those with frames.
    least: [Option<Rank>; 2],
    /// How many transactions it has ever taken.
    pub taken: u64,
    /// Rings when there is a new one, and when there is something else to run them for.
    pub bell: Arc<Bell>,
    /// Those of the transactions that wait, and of some that don't any more.
    blobs: Blobs,
    /// Where each one is, by its hash, and by what other nodes call it.
    places: BTreeMap<Hash, (Address, u64)>,
    names: BTreeMap<Hash, (Address, u64)>,
    /// How much accounts can have to pay for the frames of others.
    payers: BTreeMap<Address, U256>,
    /// How many of them would delegate an account that has this nonce.
    authorities: BTreeMap<(Address, u64), usize>,
    /// The nonces and balances of senders in the state with this root.
    senders: BTreeMap<Address, (u64, U256)>,
    senders_at: Option<Hash>,
    /// What the checks of those that wait have found, for blocks that have them.
    seen: Arc<Seen>,
}

/// Gets a transaction's place, whether it waits for another one, and the transaction.
type Each<'a> = dyn FnMut(&(Address, u64), bool, &Waiting) + 'a;

impl Pool {
    pub fn new(seen: Arc<Seen>) -> Pool {
        Pool {
            waiting: BTreeMap::new(),
            size: 0,
            with_frames: 0,
            least: [None, None],
            taken: 0,
            bell: Arc::default(),
            blobs: Blobs::default(),
            places: BTreeMap::new(),
            names: BTreeMap::new(),
            payers: BTreeMap::new(),
            authorities: BTreeMap::new(),
            senders: BTreeMap::new(),
            senders_at: None,
            seen,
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
        let waiting = self.waiting.get(self.places.get(hash)?)?;
        Some(&waiting.raw)
    }

    /// The one that other nodes call this, as they send it to each other, which is
    /// with its blobs.
    pub fn find_whole(&self, payload_hash: &Hash) -> Option<Vec<u8>> {
        let waiting = self.find_payload(payload_hash)?;
        if !waiting.public {
            return None;
        }
        Some(match self.blobs.of(&waiting.hash) {
            Some(blobs) => join(&waiting.raw, blobs),
            None => waiting.raw.to_vec(),
        })
    }

    fn find_payload(&self, payload_hash: &Hash) -> Option<&Waiting> {
        self.waiting.get(self.names.get(payload_hash)?)
    }

    // Use the same normalized per-gas fee as block selection. Admission and
    // later on-demand proving are independent of this speculative filter.
    pub(crate) fn can_stage(&self, hash: &Hash, head: &Header) -> bool {
        self.places
            .get(hash)
            .and_then(|key| self.waiting.get(key))
            .is_some_and(|item| {
                item.has_frames && item.max_fee >= next_base_fee(head).unwrap_or(head.base_fee)
            })
    }

    pub(crate) fn announcements(&self) -> Vec<(u8, usize, Hash)> {
        self.waiting
            .values()
            .filter_map(Waiting::announcement)
            .collect()
    }

    pub(crate) fn announcement(&self, hash: &Hash) -> Option<(u8, usize, Hash)> {
        self.waiting.get(self.places.get(hash)?)?.announcement()
    }

    pub(crate) fn may_announce(&self, name: &Hash) -> bool {
        self.find_payload(name).is_some_and(|item| item.public)
    }

    /// Whether the one that other nodes call this is here.
    pub fn has_payload(&self, payload_hash: &Hash) -> bool {
        self.find_payload(payload_hash).is_some()
    }

    /// What other nodes call the transaction with this hash.
    pub fn payload_hash(&self, hash: &Hash) -> Option<Hash> {
        let waiting = self.waiting.get(self.places.get(hash)?)?;
        Some(waiting.payload_hash)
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
    /// a check of their proofs is missing, or who has signed its authorizations, this returns
    /// nothing: that takes long, and doesn't need the pool.
    pub fn add(
        &mut self,
        config: &Config,
        head: &Header,
        state: &mut State,
        offer: &Offer,
        are_checked: bool,
    ) -> Result<Option<Hash>, String> {
        let rules = match config.rules_at(head.timestamp) {
            Some(rules) => rules,
            None => return Err(String::from("no fork is known for this time")),
        };
        if offer.fork != rules.fork {
            return Err(String::from(NEW_RULES));
        }
        let (transaction, hash, sent) = (&offer.transaction, offer.hash, &offer.blobs);
        if transaction.kind == 4 && rules.fork < Fork::Prague
            || transaction.kind == 6 && rules.fork < Fork::Bogota
        {
            return Err(String::from("this type of transaction isn't in force yet"));
        }
        let has_blobs = transaction.kind == 3 || !transaction.blob_hashes.is_empty();
        if has_blobs {
            match sent.as_ref().or(self.blobs.of(&hash)) {
                Some(blobs) => check_blobs(&rules, transaction, blobs)?,
                None => return Err(String::from("the transaction came without its blobs")),
            }
        } else if sent.is_some() {
            return Err(String::from("the transaction has no blobs"));
        } else {
            check(&rules, transaction)?;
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
        let key = (transaction.sender, transaction.nonce);
        let ahead = transaction.nonce - nonce;
        let public = transaction
            .frames
            .as_ref()
            .is_none_or(|frames| ahead == 0 && public_prefix(frames));
        if offer.from_peer && !public {
            return Err(PRIVATE_PREFIX.into());
        }
        if ahead > MOST_AHEAD {
            let before = self.waiting.range((key.0, nonce)..key).count();
            if before as u64 != ahead {
                return Err(String::from(TOO_EARLY));
            }
        }
        self.check_code(&key, nonce, transaction, rules.fork, state)?;
        let cost = match &transaction.frames {
            // Somebody else may pay for them, which shows below.
            Some(_) => u256::ZERO,
            None => match most_cost(transaction) {
                Some(cost) => cost,
                None => return Err(String::from(TOO_POOR)),
            },
        };
        self.check_funds(&key, &transaction.sender, &cost, state)?;
        let (tip, max_fee, max_blob_fee) = match &transaction.frames {
            // Their fee is for all of their gas, and for blobs.
            Some(frames) => {
                let gas = most_frame_gas(rules.fork, transaction).unwrap_or(1);
                let max_fee = frames.max_fee.div(&U256::from_u64(gas));
                (frames.max_priority_fee, max_fee, frames.max_fee)
            }
            None => (
                transaction.max_priority_fee,
                transaction.max_fee,
                transaction.max_blob_fee,
            ),
        };
        if tip.is_zero() {
            return Err(String::from("transaction underpriced: it offers no tip"));
        }
        let mut new = Waiting {
            wire_size: offer.raw.len(),
            has_frames: transaction.frames.is_some(),
            public,
            admitted_at: rules.fork,
            frame_fee: transaction.frames.as_ref().map(|tx| tx.max_fee),
            cost,
            payer: None,
            authorities: Vec::new(),
            since: head.timestamp,
            order: self.taken,
            hash,
            payload_hash: offer.payload_hash,
            whole: offer.whole,
            raw: offer.raw.clone(),
            tip,
            max_fee,
            max_blob_fee: if has_blobs { Some(max_blob_fee) } else { None },
        };
        match self.waiting.get(&key) {
            Some(old) if old.hash == new.hash => return Ok(Some(hash)),
            Some(old) if !new.is_worth_more(old) => {
                return Err(String::from("replacement transaction underpriced"));
            }
            _ => (),
        }
        if !offer.has_right_signatures {
            return Err(String::from(
                "not a valid transaction: a signature is wrong",
            ));
        }
        let prices = Prices::after(head, &rules);
        if let Some(frames) = &transaction.frames {
            let mut payer = find_payer(
                config,
                head,
                rules.fork,
                &prices,
                state,
                transaction,
                public,
            );
            if public && payer.is_none() {
                if offer.from_peer {
                    return Err(PRIVATE_PREFIX.into());
                }
                new.public = false;
                payer = find_payer(config, head, rules.fork, &prices, state, transaction, false);
            }
            let payer = payer.ok_or_else(|| String::from(NO_PAYER))?;
            self.check_funds(&key, &payer, &frames.max_fee, state)?;
            if payer == transaction.sender {
                new.cost = frames.max_fee;
            } else {
                new.payer = Some((payer, frames.max_fee));
            }
        }
        if transaction.kind == 4 {
            if !offer.has_signers && !are_checked {
                return Ok(None);
            }
            new.authorities = self.check_authorities(&key, transaction, config, state)?;
        }
        // Nothing else goes for it before all checks are done.
        let mut bundle = None;
        if has_blobs {
            let rank = self.rank_of(&key, &new, &prices, state);
            match self.place_blobs(&key, &hash, sent.clone())? {
                Place::Kept => (),
                Place::New(sent) if self.blobs.room(&sent).is_enough() => bundle = Some(sent),
                Place::New(sent) => {
                    let worse = self.worse(&key, rank, &prices, state);
                    let dropped = self.dropped_for(&sent, worse)?;
                    if are_checked {
                        for other in dropped {
                            self.drop_one(&other);
                        }
                    }
                    bundle = Some(sent);
                }
            }
            if bundle.is_some() && !are_checked {
                return Ok(None);
            }
        }
        self.make_room(&key, &new, &prices, state)?;
        match bundle {
            Some(sent) => self.blobs.add(hash, sent),
            None => self.blobs.mark(&hash, None),
        }
        self.taken += 1;
        self.bell.ring();
        self.drop_one(&key);
        if let Some(blobs) = self.blobs.of(&hash) {
            new.wire_size = join(&new.raw, blobs).len();
        }
        self.size += new.raw.len();
        self.with_frames += new.has_frames as usize;
        if let Some((payer, cost)) = &new.payer {
            let all = self.payers.entry(*payer).or_insert(u256::ZERO);
            // They can't be more than what the account has.
            *all = all.wrapping_add(cost);
        }
        for authority in &new.authorities {
            *self.authorities.entry(*authority).or_insert(0) += 1;
        }
        self.places.insert(hash, key);
        self.names.insert(new.payload_hash, key);
        self.seen.add(new.whole, offer.fork, transaction);
        self.waiting.insert(key, new);
        Ok(Some(hash))
    }

    fn remove(&mut self, key: &(Address, u64)) -> Option<Waiting> {
        let old = self.waiting.remove(key)?;
        self.size -= old.raw.len();
        self.with_frames -= old.has_frames as usize;
        self.places.remove(&old.hash);
        self.names.remove(&old.payload_hash);
        self.seen.remove(&old.whole);
        if let Some((payer, cost)) = &old.payer {
            if let Some(all) = self.payers.get_mut(payer) {
                *all = all.wrapping_sub(cost);
                if all.is_zero() {
                    self.payers.remove(payer);
                }
            }
        }
        for authority in &old.authorities {
            if let Some(count) = self.authorities.get_mut(authority) {
                *count -= 1;
                if *count == 0 {
                    self.authorities.remove(authority);
                }
            }
        }
        Some(old)
    }

    /// The transactions of an account, but for the one with this key.
    fn others<'a>(
        &'a self,
        account: &Address,
        key: &'a (Address, u64),
    ) -> impl Iterator<Item = &'a Waiting> {
        self.waiting
            .range((*account, 0)..=(*account, u64::MAX))
            .filter(move |(other, _)| *other != key)
            .map(|(_, waiting)| waiting)
    }

    /// Whether the account has enough for one that costs it so much, together with all that
    /// it pays for already. `key` is where the new one goes, so what is there doesn't count.
    fn check_funds(
        &self,
        key: &(Address, u64),
        payer: &Address,
        cost: &U256,
        state: &mut State,
    ) -> Result<(), String> {
        let poor = || String::from(TOO_POOR);
        let mut all = *cost;
        for waiting in self.others(payer, key) {
            all = all.checked_add(&waiting.cost).ok_or_else(poor)?;
        }
        if let Some(others) = self.payers.get(payer) {
            all = all.checked_add(others).ok_or_else(poor)?;
            if let Some((old_payer, cost)) = self.waiting.get(key).and_then(|old| old.payer) {
                if old_payer == *payer {
                    all = all.wrapping_sub(&cost);
                }
            }
        }
        if all > state.balance(payer) {
            return Err(poor());
        }
        Ok(())
    }

    /// The code of an account can take away its money or change its nonce at any time, and then
    /// all that wait for that were for nothing. So one with code can have only one, as in Geth
    /// and Reth, and so can one that is about to get some. `nonce` is the account's.
    fn check_code(
        &self,
        key: &(Address, u64),
        nonce: u64,
        transaction: &Transaction,
        fork: Fork,
        state: &mut State,
    ) -> Result<(), String> {
        let has_code = state.code_hash(&key.0) != EMPTY_CODE_HASH;
        if has_code && transaction.frames.is_none() {
            let place = state.code_of(&key.0);
            let code = &state.code(place).bytes;
            if delegated_to(fork, code).is_none() || code[2] != 0 {
                return Err(String::from("the sender's own key can't send any"));
            }
        }
        let mut later = self.authorities.range((key.0, nonce)..=(key.0, u64::MAX));
        let will_delegate = later.next().is_some();
        // EIP-8288 builders can aggregate signatures across consecutive transactions
        // of a contract wallet. Keep the single slot for accounts that delegate.
        if fork >= Fork::Bogota8288 && transaction.frames.is_some() && has_code && !will_delegate {
            let place = state.code_of(&key.0);
            if delegated_to(fork, &state.code(place).bytes).is_none() {
                let ahead = key.1 - nonce;
                if ahead >= MOST_WALLET_FRAMES
                    || self
                        .waiting
                        .range((key.0, nonce)..*key)
                        .filter(|(_, tx)| tx.has_frames)
                        .count() as u64
                        != ahead
                {
                    return Err(String::from(FRAME_QUEUE));
                }
                return Ok(());
            }
        }
        if has_code || will_delegate {
            if key.1 != nonce || self.others(&key.0, key).next().is_some() {
                return Err(String::from(ONE_AT_A_TIME));
            }
        }
        // EIP-8141 has the same for them, whatever the account is.
        if transaction.frames.is_some() && self.others(&key.0, key).any(|other| other.has_frames) {
            return Err(String::from(ONE_WITH_FRAMES));
        }
        Ok(())
    }

    /// The other side of that: which accounts a transaction delegates, unless one of them has
    /// several here. An old authorization, which anybody can copy, does nothing.
    fn check_authorities(
        &self,
        key: &(Address, u64),
        transaction: &Transaction,
        config: &Config,
        state: &mut State,
    ) -> Result<Vec<(Address, u64)>, String> {
        let mut out = Vec::with_capacity(transaction.authorizations.len());
        for one in &transaction.authorizations {
            if !one.chain_id.is_zero() && one.chain_id != U256::from_u64(config.chain_id) {
                continue;
            }
            if let Some(account) = one.signer() {
                let has_several = self.others(&account, key).nth(1).is_some();
                if has_several && one.nonce >= state.nonce(&account) {
                    return Err(String::from(IS_RESERVED));
                }
                out.push((account, one.nonce));
            }
        }
        Ok(out)
    }

    /// Finds out what all senders have. A block changes only a few accounts, so the others
    /// stay as they are if this is the state after the next one.
    fn look_up_senders(&mut self, state: &mut State) {
        let root = state.root();
        if self.senders_at != Some(root) {
            match state.last_commit() {
                Some(last) if self.senders_at == Some(last.before) && last.after == root => {
                    for address in &last.accounts {
                        self.senders.remove(address);
                    }
                }
                _ => self.senders.clear(),
            }
        }
        let mut senders = BTreeMap::new();
        let mut last = None;
        for (sender, _) in self.waiting.keys() {
            if last == Some(*sender) {
                continue;
            }
            last = Some(*sender);
            let has = match self.senders.get(sender) {
                Some(has) => *has,
                None => (state.nonce(sender), state.balance(sender)),
            };
            senders.insert(*sender, has);
        }
        self.senders = senders;
        self.senders_at = match state.problem() {
            Some(_) => None,
            None => Some(root),
        };
    }

    /// The nonce and the balance of a sender, after `look_up_senders`.
    fn sender(&self, address: &Address) -> (u64, U256) {
        match self.senders.get(address) {
            Some(has) => *has,
            None => (0, u256::ZERO),
        }
    }

    /// The ranks of all. One can't be in a block before those of its sender that come
    /// first, so it has no better rank than they.
    fn ranks(&mut self, prices: &Prices, state: &mut State) -> Vec<(Rank, (Address, u64))> {
        self.look_up_senders(state);
        let mut out = Vec::with_capacity(self.waiting.len());
        let mut sender = None;
        let (mut first, mut next, mut left) = (0, 0, u256::ZERO);
        let mut lowest = Rank::Stuck;
        for (key, waiting) in &self.waiting {
            if sender != Some(key.0) {
                sender = Some(key.0);
                (first, left) = self.sender(&key.0);
                next = first;
                lowest = Rank::Good(u256::MAX);
            }
            let mut rank = prices.rank(waiting);
            match left.checked_sub(&waiting.cost) {
                Some(rest) if key.1 == next => {
                    left = rest;
                    next += 1;
                }
                _ => rank = Rank::Stuck,
            }
            if rank > Rank::Many && key.1 - first > MOST_AHEAD {
                rank = Rank::Many;
            }
            if rank < lowest {
                lowest = rank;
            }
            out.push((lowest, *key));
        }
        out
    }

    /// The rank that a new one would have.
    fn rank_of(
        &self,
        key: &(Address, u64),
        new: &Waiting,
        prices: &Prices,
        state: &mut State,
    ) -> Rank {
        let mut lowest = prices.rank(new);
        let mut nonce = state.nonce(&key.0);
        if key.1 - nonce > MOST_AHEAD {
            lowest = Rank::Many;
        }
        while nonce < key.1 {
            let rank = match self.waiting.get(&(key.0, nonce)) {
                Some(waiting) => prices.rank(waiting),
                None => return Rank::Stuck,
            };
            if rank < lowest {
                lowest = rank;
            }
            nonce += 1;
        }
        lowest
    }

    /// Those of other senders that have a lower rank, from the lowest on. Of each sender,
    /// the last one comes first.
    fn worse(
        &mut self,
        key: &(Address, u64),
        rank: Rank,
        prices: &Prices,
        state: &mut State,
    ) -> Vec<(Rank, (Address, u64))> {
        let mut all = self.ranks(prices, state);
        all.retain(|(other, (sender, _))| *other < rank && *sender != key.0);
        all.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
        all
    }

    fn is_full(&self, size: usize) -> bool {
        self.waiting.len() >= MOST_TRANSACTIONS || self.size + size > MOST_IN_ALL
    }

    /// If the pool is full, drops the worst that others have sent, as long as they are worse
    /// than the new one. If there is only no room for more frames, some of those have to go.
    fn make_room(
        &mut self,
        key: &(Address, u64),
        new: &Waiting,
        prices: &Prices,
        state: &mut State,
    ) -> Result<(), String> {
        let old = self.waiting.get(key);
        let is_full = old.is_none() && self.is_full(new.raw.len());
        let more_frames = new.has_frames && !old.is_some_and(|old| old.has_frames);
        let only_frames = !is_full && more_frames && self.with_frames >= MOST_WITH_FRAMES;
        if !is_full && !only_frames {
            return Ok(());
        }
        let full = String::from("too many transactions are waiting that offer more");
        let rank = self.rank_of(key, new, prices, state);
        if self.least[only_frames as usize].is_some_and(|least| rank <= least) {
            return Err(full);
        }
        let mut worse = self.worse(key, rank, prices, state);
        if only_frames {
            worse.retain(|(_, old)| self.waiting[old].has_frames);
        }
        let has_room = |pool: &Pool| match only_frames {
            true => pool.with_frames < MOST_WITH_FRAMES,
            false => !pool.is_full(new.raw.len()),
        };
        for (count, (_, old)) in worse.iter().enumerate() {
            if count >= DROPPED_AT_ONCE && has_room(self) {
                break;
            }
            self.drop_one(old);
        }
        if !has_room(self) {
            self.least[only_frames as usize] = Some(rank);
            return Err(full);
        }
        self.least = [None, None];
        Ok(())
    }

    /// Finds out whether the blobs of a transaction that is about to wait are here already,
    /// or else their proofs have to be checked.
    fn place_blobs(
        &self,
        key: &(Address, u64),
        transaction: &Hash,
        sent: Option<Sidecar>,
    ) -> Result<Place, String> {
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
        if let Some(kept) = self.blobs.of(transaction) {
            let is_same = match &sent {
                Some(sent) => sent.has_cells() == kept.has_cells(),
                None => true,
            };
            if is_same {
                return Ok(Place::Kept);
            }
        }
        match sent {
            Some(sent) => Ok(Place::New(sent)),
            None => Err(String::from("the transaction came without its blobs")),
        }
    }

    /// Which of the worse ones have to go to make room for blobs.
    fn dropped_for(
        &self,
        sent: &Sidecar,
        worse: Vec<(Rank, (Address, u64))>,
    ) -> Result<Vec<(Address, u64)>, String> {
        let mut dropped = Vec::new();
        let mut room = self.blobs.room(sent);
        for (_, key) in worse {
            if let Some(blobs) = self.blobs.of(&self.waiting[&key].hash) {
                room.add(blobs);
                dropped.push(key);
            }
            if room.is_enough() {
                return Ok(dropped);
            }
        }
        Err(String::from("too many blobs are waiting"))
    }

    fn drop_one(&mut self, key: &(Address, u64)) {
        if let Some(old) = self.remove(key) {
            self.blobs.remove(&old.hash);
        }
    }

    /// All transactions with their senders and nonces, and whether one before them
    /// is missing.
    pub fn content(&self, state: &mut State) -> Vec<(Address, u64, bool, Vec<u8>)> {
        let mut out = Vec::with_capacity(self.waiting.len());
        self.for_each(state, &mut |key, is_blocked, waiting| {
            out.push((key.0, key.1, is_blocked, waiting.raw.clone()));
        });
        out
    }

    /// How many could go into a block after those before them, and how many can't yet.
    pub fn counts(&self, state: &mut State) -> [usize; 2] {
        let mut counts = [0, 0];
        self.for_each(state, &mut |_, is_blocked, _| {
            counts[is_blocked as usize] += 1
        });
        counts
    }

    fn for_each(&self, state: &mut State, each: &mut Each<'_>) {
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
            each(key, !is_next, waiting);
        }
    }

    /// Drops the transactions whose nonces have been used, those whose blobs have proofs
    /// for an older fork, and those that no block could have for a long time. `state` is
    /// the one after `head`.
    pub fn clean(&mut self, config: &Config, head: &Header, fork: Fork, state: &mut State) {
        let mut old = Vec::new();
        if let Some(rules) = config.rules_at(head.timestamp) {
            for (rank, key) in self.ranks(&Prices::after(head, &rules), state) {
                let is_old = head.timestamp > self.waiting[&key].since.saturating_add(MOST_WAIT);
                // Whether a block could still have frames shows only when they run.
                if is_old && (rank == Rank::Stuck || self.waiting[&key].has_frames) {
                    old.push(key);
                }
            }
        }
        self.least = [None, None];
        self.look_up_senders(state);
        for (key, waiting) in &self.waiting {
            let is_usable = match self.blobs.of(&waiting.hash) {
                Some(blobs) => blobs.has_cells() == wants_cells(fork),
                None => waiting.max_blob_fee.is_none(),
            };
            if key.1 < self.sender(&key.0).0 || !is_usable {
                old.push(*key);
            }
        }
        // Recheck only public frame transactions on a new canonical head.
        // Private nonce queues must never be promoted just because the head moved.
        if let Some(rules) = config.rules_at(head.timestamp) {
            let prices = Prices::after(head, &rules);
            for (key, item) in &self.waiting {
                if !item.has_frames || !item.public {
                    continue;
                }
                let valid = key.1 == self.sender(&key.0).0
                    && Transaction::decode(&item.raw, fork)
                        .ok()
                        .is_some_and(|mut tx| {
                            let Some(frames) = tx.frames.as_mut() else {
                                return false;
                            };
                            if !public_prefix(frames) {
                                return false;
                            }
                            if item.admitted_at == fork {
                                // All public proofs precede payment and ran on admission.
                                // Never cache state-dependent approval or verifier bytecode.
                                for frame in frames
                                    .frames
                                    .iter_mut()
                                    .take_while(|frame| frame.mode == evm::PROOF)
                                {
                                    frame.is_proved = Some(true);
                                }
                            } else if check(&rules, &tx).is_err()
                                || !has_right_signatures(&mut tx, fork)
                                || transaction_hash(&item.raw, fork) != item.hash
                                || chain::payload_hash(&item.raw, fork) != item.payload_hash
                            {
                                return false;
                            }
                            find_payer(config, head, fork, &prices, state, &tx, true)
                                == Some(tx.sender)
                        });
                if !valid {
                    old.push(*key);
                }
            }
        }
        for key in old {
            if let Some(waiting) = self.remove(&key) {
                self.blobs.mark(&waiting.hash, Some(head.number));
            }
        }
        self.blobs.forget(head.number.saturating_sub(KEPT_BLOCKS));
    }

    /// The transactions in the order in which they should go into a block: the
    /// highest tip first and then the oldest, but each sender's own by their nonces.
    /// Blobs need the proofs that the block's fork wants.
    pub fn best(&self, state: &mut State, base_fee: &U256, fork: Fork) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        self.each_best(state, base_fee, fork, |waiting| {
            out.push(waiting.raw.clone());
            true
        });
        out
    }

    /// Those of the first `most` that aren't in `known`, with the hashes of all their bytes.
    pub fn first_unknown(
        &self,
        state: &mut State,
        base_fee: &U256,
        fork: Fork,
        most: usize,
        known: &BTreeSet<Hash>,
    ) -> Vec<(Hash, &[u8])> {
        let mut out = Vec::new();
        let mut left = most;
        self.each_best(state, base_fee, fork, |waiting| {
            if !known.contains(&waiting.whole) {
                out.push((waiting.whole, waiting.raw.as_slice()));
            }
            left = left.saturating_sub(1);
            left > 0
        });
        out
    }

    /// Goes through them in this order until `take` has enough.
    fn each_best<'a>(
        &'a self,
        state: &mut State,
        base_fee: &U256,
        fork: Fork,
        mut take: impl FnMut(&'a Waiting) -> bool,
    ) {
        // The next one of each sender, by its rank.
        let mut next: BTreeMap<((U256, u64), Address), u64> = BTreeMap::new();
        let mut last = None;
        for key in self.waiting.keys() {
            if last != Some(key.0) {
                last = Some(key.0);
                let nonce = state.nonce(&key.0);
                if let Some(rank) = self.rank_in_block(&key.0, nonce, base_fee, fork) {
                    next.insert((rank, key.0), nonce);
                }
            }
        }
        while let Some(((_, sender), nonce)) = next.pop_last() {
            if !take(&self.waiting[&(sender, nonce)]) {
                return;
            }
            if let Some(rank) = self.rank_in_block(&sender, nonce + 1, base_fee, fork) {
                next.insert((rank, sender), nonce + 1);
            }
        }
    }

    /// What the coinbase gets for each unit of gas, if the transaction is here,
    /// with the right blobs, and its fee is enough. The second number is higher for older ones.
    fn rank_in_block(
        &self,
        sender: &Address,
        nonce: u64,
        base_fee: &U256,
        fork: Fork,
    ) -> Option<(U256, u64)> {
        let waiting = self.waiting.get(&(*sender, nonce))?;
        if waiting.max_blob_fee.is_some()
            && self.blobs.of(&waiting.hash)?.has_cells() != wants_cells(fork)
        {
            return None;
        }
        let room = waiting.max_fee.checked_sub(base_fee)?;
        Some((std::cmp::min(room, waiting.tip), u64::MAX - waiting.order))
    }
}

#[test]
fn expiry_requires_exact_code_and_is_inclusive() {
    let sender = [1; 20];
    let frame = evm::TransactionFrame {
        mode: VERIFY,
        flags: 0,
        to: Some(chain::EXPIRY_VERIFIER),
        gas: 30_000,
        state_gas: 0,
        value: u256::ZERO,
        data: 1000u64.to_be_bytes().to_vec(),
        left_out: 0,
        is_proved: None,
    };
    let approve = evm::TransactionFrame {
        flags: APPROVE_SCOPE,
        to: None,
        data: Vec::new(),
        gas: 70_000,
        state_gas: 500_000,
        ..frame.clone()
    };
    let mut tx = FrameTransaction {
        sender,
        nonce: 0,
        max_fee: U256::from_u64(1000),
        max_priority_fee: U256::from_u64(1),
        signature_hash: [0; 40],
        frames: vec![frame, approve],
    };
    assert!(public_prefix(&tx));
    tx.frames[1].gas += 1;
    assert!(!public_prefix(&tx));
    tx.frames[1].gas -= 1;
    tx.frames[1].state_gas += 1;
    assert!(!public_prefix(&tx));
    tx.frames[1].state_gas -= 1;
    let fork = Fork::Bogota8288V2;
    let mut state = State::new();
    state.insert_account(
        sender,
        0,
        tx.max_fee,
        vec![0x60, 3, 0x5f, 0x5f, 0xaa],
        BTreeMap::new(),
    );
    assert!(!public_state(&tx, &mut state, fork, 999));
    state.insert_account(
        chain::EXPIRY_VERIFIER,
        0,
        u256::ZERO,
        EXPIRY_CODE.to_vec(),
        BTreeMap::new(),
    );
    assert!(public_state(&tx, &mut state, fork, 1000));
    assert!(!public_state(&tx, &mut state, fork, 1001));
    let common = evm::Transaction {
        origin: sender,
        gas_price: u256::ZERO,
        blob_hashes: Vec::new(),
    };
    let block = Block {
        chain_id: 1,
        number: 1,
        timestamp: 1000,
        coinbase: [0; 20],
        gas_limit: 60_000_000,
        base_fee: u256::ZERO,
        prev_randao: [0; 32],
        blob_base_fee: u256::ZERO,
        slot_number: 1,
        hashes: Vec::new(),
        has_all_hashes: true,
    };
    state.commit().unwrap();
    assert!(validate_prefix(&mut state, &block, fork, &tx, &common, true).is_ok());
}

#[test]
fn public_deployment_checks_factory_sender_and_initcode() {
    let fork = Fork::Bogota8288V2;
    let block = Block {
        chain_id: 1,
        number: 1,
        timestamp: 1000,
        coinbase: [0; 20],
        gas_limit: 60_000_000,
        base_fee: u256::ZERO,
        prev_randao: [0; 32],
        blob_base_fee: u256::ZERO,
        slot_number: 1,
        hashes: Vec::new(),
        has_all_hashes: true,
    };
    for (prefix, allowed) in [("", true), ("4250", false), ("5f5f5ff050", false)] {
        // Return a five-byte wallet that approves execution and payment.
        let init = json::hex(&format!("{prefix}6460035f5faa5f526005601bf3")).unwrap();
        let mut preimage = vec![0xff];
        preimage.extend_from_slice(&FACTORY);
        preimage.extend_from_slice(&[0; 32]);
        preimage.extend_from_slice(&hashes::keccak256(&init));
        let sender: Address = hashes::keccak256(&preimage)[12..].try_into().unwrap();
        let deploy = evm::TransactionFrame {
            mode: 0,
            flags: 0,
            to: Some(FACTORY),
            gas: 70_000,
            state_gas: 500_000,
            value: u256::ZERO,
            data: [&[0; 32][..], &init].concat(),
            left_out: 0,
            is_proved: None,
        };
        let approve = evm::TransactionFrame {
            mode: VERIFY,
            flags: APPROVE_SCOPE,
            to: None,
            data: Vec::new(),
            gas: 30_000,
            state_gas: 0,
            ..deploy.clone()
        };
        let mut tx = FrameTransaction {
            sender,
            nonce: 0,
            max_fee: U256::from_u64(1000),
            max_priority_fee: U256::from_u64(1),
            signature_hash: [0; 40],
            frames: vec![deploy, approve],
        };
        assert!(public_prefix(&tx));
        tx.frames[0].data[0] = 1;
        assert!(!public_prefix(&tx));
        tx.frames[0].data[0] = 0;
        let mut state = State::new();
        state.insert_account(sender, 0, tx.max_fee, Vec::new(), BTreeMap::new());
        assert!(!public_state(&tx, &mut state, fork, 1000));
        state.insert_account(
            FACTORY,
            1,
            u256::ZERO,
            FACTORY_CODE.to_vec(),
            BTreeMap::new(),
        );
        state.commit().unwrap();
        assert!(public_state(&tx, &mut state, fork, 1000));
        let common = evm::Transaction {
            origin: sender,
            gas_price: u256::ZERO,
            blob_hashes: Vec::new(),
        };
        let result = validate_prefix(&mut state, &block, fork, &tx, &common, true);
        assert_eq!(result.is_ok(), allowed, "{prefix} {result:?}");
    }
}
