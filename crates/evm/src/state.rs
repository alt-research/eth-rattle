// The accounts, and what a transaction has done to them so far.
//
// They are in tries, and come from there when something first asks for them.
// `commit` puts them back. If a trie's node or some code is needed but isn't
// known, the state remembers that, and nothing that it says counts anymore.
//
// Every change goes into a journal, so that a call that fails can be undone
// by walking back over it.

use std::collections::{BTreeMap, BTreeSet};

use hashes::keccak256;
use rlp::{Reader, put_bytes, put_list, put_u64, put_u256};
use trie::{EMPTY_ROOT, Nodes, TrieError};
use u256::U256;

use crate::{Address, Hash};

#[derive(Clone, Debug)]
struct Account {
    nonce: u64,
    balance: U256,
    /// The place of its code in `State::codes`.
    code: usize,
    /// The slots that were read or written since the last commit.
    storage: BTreeMap<U256, U256>,
    /// Where the other slots are.
    storage_root: Hash,
}

impl Account {
    fn new() -> Account {
        Account {
            nonce: 0,
            balance: u256::ZERO,
            code: EMPTY_CODE,
            storage: BTreeMap::new(),
            storage_root: EMPTY_ROOT,
        }
    }

    /// Whether EIP-161 calls for its removal.
    fn is_empty(&self) -> bool {
        self.nonce == 0 && self.balance.is_zero() && self.code == EMPTY_CODE
    }
}

#[derive(Clone, Debug)]
pub struct Code {
    pub bytes: Vec<u8>,
    pub hash: Hash,
    /// One bit for each byte, set at the valid destinations of a jump.
    destinations: Vec<u64>,
    /// Whether there are just no bytes because they aren't known.
    is_missing: bool,
}

impl Code {
    fn new(bytes: Vec<u8>, hash: Hash) -> Code {
        let mut destinations = vec![0u64; bytes.len() / 64 + 1];
        let mut at = 0;
        while at < bytes.len() {
            let op = bytes[at];
            if op == 0x5b {
                destinations[at / 64] |= 1 << (at % 64);
            } else if op >= 0x60 && op <= 0x7f {
                // Skip what a PUSH pushes.
                at += op as usize - 0x5f;
            }
            at += 1;
        }
        Code {
            bytes,
            hash,
            destinations,
            is_missing: false,
        }
    }

    fn missing(hash: Hash) -> Code {
        let mut code = Code::new(Vec::new(), hash);
        code.is_missing = true;
        code
    }

    pub fn is_destination(&self, at: usize) -> bool {
        at < self.bytes.len() && (self.destinations[at / 64] >> (at % 64)) & 1 == 1
    }
}

/// The place of the code with no bytes.
pub const EMPTY_CODE: usize = 0;

pub const EMPTY_CODE_HASH: Hash = [
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0,
    0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
];

#[derive(Clone, Debug)]
pub struct Log {
    pub address: Address,
    pub topics: Vec<Hash>,
    pub data: Vec<u8>,
}

/// How to undo one change.
#[derive(Clone, Debug)]
enum Change {
    /// The account didn't exist.
    Account(Address),
    Balance(Address, U256),
    Nonce(Address, u64),
    Code(Address, usize),
    Slot(Address, U256, U256),
    Transient(Address, U256, U256),
    WarmAddress(Address),
    WarmSlot(Address, U256),
    Created(Address),
    Destroyed(Address),
}

/// Something that was needed and isn't known.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Unknown {
    /// A node of a trie, or some code.
    Trie(TrieError),
    /// The hash of the block with this number.
    BlockHash(u64),
}

/// A moment to go back to.
#[derive(Clone, Copy, Debug)]
pub struct Snapshot {
    changes: usize,
    logs: usize,
    refund: i64,
}

#[derive(Clone, Debug)]
pub struct State {
    nodes: Nodes,
    /// Where the accounts are that nothing has asked for since the last commit.
    root: Hash,
    /// The others, with nothing for those that don't exist.
    accounts: BTreeMap<Address, Option<Account>>,
    /// The first thing that was needed and isn't known.
    problem: Option<Unknown>,
    codes: Vec<Code>,
    /// Where each hash is in `codes`.
    places: BTreeMap<Hash, usize>,

    // The rest is about the current transaction.
    journal: Vec<Change>,
    logs: Vec<Log>,
    /// What storage changes have earned. It can be negative in a call that
    /// undoes an earlier one's.
    refund: i64,
    /// What slots held before the transaction, for those that it wrote.
    originals: BTreeMap<(Address, U256), U256>,
    transient: BTreeMap<(Address, U256), U256>,
    warm_addresses: BTreeSet<Address>,
    warm_slots: BTreeSet<(Address, U256)>,
    created: BTreeSet<Address>,
    destroyed: BTreeSet<Address>,
}

impl Default for State {
    fn default() -> State {
        State::new()
    }
}

impl State {
    pub fn new() -> State {
        let mut places = BTreeMap::new();
        places.insert(EMPTY_CODE_HASH, EMPTY_CODE);
        State {
            nodes: Nodes::new(),
            root: EMPTY_ROOT,
            accounts: BTreeMap::new(),
            problem: None,
            codes: vec![Code::new(Vec::new(), EMPTY_CODE_HASH)],
            places,
            journal: Vec::new(),
            logs: Vec::new(),
            refund: 0,
            originals: BTreeMap::new(),
            transient: BTreeMap::new(),
            warm_addresses: BTreeSet::new(),
            warm_slots: BTreeSet::new(),
            created: BTreeSet::new(),
            destroyed: BTreeSet::new(),
        }
    }

    /// The state with this root, of which maybe not everything is known.
    pub fn at_root(root: Hash, nodes: Nodes, codes: Vec<Vec<u8>>) -> State {
        let mut state = State::new();
        state.root = root;
        state.nodes = nodes;
        for code in codes {
            state.add_code(code);
        }
        state
    }

    /// What was needed and isn't known, if there is such a thing. Then the rest
    /// of the state means nothing.
    pub fn problem(&self) -> Option<Unknown> {
        self.problem
    }

    /// Puts an account in place before any transaction runs.
    pub fn insert_account(
        &mut self,
        address: Address,
        nonce: u64,
        balance: U256,
        code: Vec<u8>,
        storage: BTreeMap<U256, U256>,
    ) {
        let code = self.add_code(code);
        self.accounts.insert(
            address,
            Some(Account {
                nonce,
                balance,
                code,
                storage,
                storage_root: EMPTY_ROOT,
            }),
        );
    }

    // Between the tries and the accounts.

    fn read_account(&mut self, address: &Address) -> Result<Option<Account>, TrieError> {
        let raw = match self.nodes.get(&self.root, &keccak256(address))? {
            Some(raw) => raw,
            None => return Ok(None),
        };
        let mut reader = Reader::of_list(&raw)?;
        let nonce = reader.u64()?;
        let balance = reader.u256()?;
        let storage_root = reader.hash()?;
        let code_hash = reader.hash()?;
        reader.finish()?;
        Ok(Some(Account {
            nonce,
            balance,
            code: self.place_of(code_hash),
            storage: BTreeMap::new(),
            storage_root,
        }))
    }

    fn read_slot(&self, root: &Hash, key: &U256) -> Result<U256, TrieError> {
        match self.nodes.get(root, &keccak256(&key.to_be_bytes()))? {
            Some(raw) => Ok(Reader::new(&raw).u256()?),
            None => Ok(u256::ZERO),
        }
    }

    /// Remembers that something isn't known.
    pub fn note(&mut self, problem: Unknown) {
        if self.problem.is_none() {
            self.problem = Some(problem);
        }
    }

    /// The account, if it exists.
    fn find(&mut self, address: &Address) -> Option<&mut Account> {
        if !self.accounts.contains_key(address) {
            let account = match self.read_account(address) {
                Ok(account) => account,
                Err(problem) => {
                    self.note(Unknown::Trie(problem));
                    None
                }
            };
            self.accounts.insert(*address, account);
        }
        match self.accounts.get_mut(address) {
            Some(Some(account)) => Some(account),
            _ => None,
        }
    }

    /// Puts the accounts into the tries, and returns the new root. No
    /// transaction may be under way.
    pub fn commit(&mut self) -> Result<Hash, Unknown> {
        if let Some(problem) = self.problem {
            return Err(problem);
        }
        self.update_tries().map_err(Unknown::Trie)
    }

    fn update_tries(&mut self) -> Result<Hash, TrieError> {
        let mut changes = Vec::with_capacity(self.accounts.len());
        for (address, found) in &self.accounts {
            let mut encoded = Vec::new();
            if let Some(account) = found {
                let mut slots = Vec::with_capacity(account.storage.len());
                for (key, value) in &account.storage {
                    let mut encoded = Vec::new();
                    if !value.is_zero() {
                        put_u256(&mut encoded, value);
                    }
                    slots.push((keccak256(&key.to_be_bytes()).to_vec(), encoded));
                }
                let storage_root = self.nodes.update(&account.storage_root, slots)?;
                let mut fields = Vec::new();
                put_u64(&mut fields, account.nonce);
                put_u256(&mut fields, &account.balance);
                put_bytes(&mut fields, &storage_root);
                put_bytes(&mut fields, &self.codes[account.code].hash);
                put_list(&mut encoded, &fields);
            }
            changes.push((keccak256(address).to_vec(), encoded));
        }
        self.root = self.nodes.update(&self.root, changes)?;
        self.accounts.clear();
        Ok(self.root)
    }

    // Code.

    pub fn code(&self, place: usize) -> &Code {
        &self.codes[place]
    }

    /// Stores some code, and returns its place.
    pub fn add_code(&mut self, bytes: Vec<u8>) -> usize {
        let hash = keccak256(&bytes);
        let place = self.place_of(hash);
        if self.codes[place].is_missing {
            self.codes[place] = Code::new(bytes, hash);
        }
        place
    }

    /// The place of the code with this hash, which may not be known yet.
    fn place_of(&mut self, hash: Hash) -> usize {
        if let Some(place) = self.places.get(&hash) {
            return *place;
        }
        let place = self.codes.len();
        self.codes.push(Code::missing(hash));
        self.places.insert(hash, place);
        place
    }

    // Reading accounts.

    pub fn exists(&mut self, address: &Address) -> bool {
        self.find(address).is_some()
    }

    /// Whether the account exists and isn't empty.
    pub fn is_alive(&mut self, address: &Address) -> bool {
        match self.find(address) {
            Some(account) => !account.is_empty(),
            None => false,
        }
    }

    pub fn balance(&mut self, address: &Address) -> U256 {
        match self.find(address) {
            Some(account) => account.balance,
            None => u256::ZERO,
        }
    }

    pub fn nonce(&mut self, address: &Address) -> u64 {
        match self.find(address) {
            Some(account) => account.nonce,
            None => 0,
        }
    }

    /// The hash of the account's code.
    pub fn code_hash(&mut self, address: &Address) -> Hash {
        match self.find(address) {
            Some(account) => {
                let place = account.code;
                self.codes[place].hash
            }
            None => EMPTY_CODE_HASH,
        }
    }

    /// The place of the account's code, whose bytes have to be known.
    pub fn code_of(&mut self, address: &Address) -> usize {
        let place = match self.find(address) {
            Some(account) => account.code,
            None => EMPTY_CODE,
        };
        if self.codes[place].is_missing {
            self.note(Unknown::Trie(TrieError::Missing(self.codes[place].hash)));
        }
        place
    }

    pub fn slot(&mut self, address: &Address, key: &U256) -> U256 {
        let root = match self.find(address) {
            Some(account) => match account.storage.get(key) {
                Some(value) => return *value,
                None => account.storage_root,
            },
            None => return u256::ZERO,
        };
        let value = match self.read_slot(&root, key) {
            Ok(value) => value,
            Err(problem) => {
                self.note(Unknown::Trie(problem));
                u256::ZERO
            }
        };
        self.existing(address).storage.insert(*key, value);
        value
    }

    /// What the slot held when the transaction began.
    pub fn original_slot(&mut self, address: &Address, key: &U256) -> U256 {
        match self.originals.get(&(*address, *key)) {
            Some(value) => *value,
            None => self.slot(address, key),
        }
    }

    /// Whether a contract could be created here.
    pub fn is_vacant(&mut self, address: &Address) -> bool {
        let account = match self.find(address) {
            Some(account) => account,
            None => return true,
        };
        if account.nonce != 0 || account.code != EMPTY_CODE || account.storage_root != EMPTY_ROOT {
            return false;
        }
        for value in account.storage.values() {
            if !value.is_zero() {
                return false;
            }
        }
        true
    }

    // Changing accounts.

    /// The account, which is added if there is none.
    fn account_mut(&mut self, address: &Address) -> &mut Account {
        if !self.exists(address) {
            self.journal.push(Change::Account(*address));
            self.accounts.insert(*address, Some(Account::new()));
        }
        self.existing(address)
    }

    pub fn set_balance(&mut self, address: &Address, balance: U256) {
        let account = self.account_mut(address);
        let old = account.balance;
        account.balance = balance;
        self.journal.push(Change::Balance(*address, old));
    }

    /// Pays `amount`. The balance can't overflow, since there isn't that much
    /// ether.
    pub fn add_balance(&mut self, address: &Address, amount: &U256) {
        if amount.is_zero() && !self.exists(address) {
            return;
        }
        let balance = self.balance(address).wrapping_add(amount);
        self.set_balance(address, balance);
    }

    /// Moves `amount`, if there is enough.
    pub fn transfer(&mut self, from: &Address, to: &Address, amount: &U256) -> bool {
        if amount.is_zero() {
            return true;
        }
        match self.balance(from).checked_sub(amount) {
            Some(rest) => {
                self.set_balance(from, rest);
                self.add_balance(to, amount);
                true
            }
            None => false,
        }
    }

    pub fn set_nonce(&mut self, address: &Address, nonce: u64) {
        let account = self.account_mut(address);
        let old = account.nonce;
        account.nonce = nonce;
        self.journal.push(Change::Nonce(*address, old));
    }

    pub fn set_code(&mut self, address: &Address, bytes: Vec<u8>) {
        let place = self.add_code(bytes);
        let account = self.account_mut(address);
        let old = account.code;
        account.code = place;
        self.journal.push(Change::Code(*address, old));
    }

    pub fn set_slot(&mut self, address: &Address, key: U256, value: U256) {
        let old = self.slot(address, &key);
        if !self.originals.contains_key(&(*address, key)) {
            self.originals.insert((*address, key), old);
        }
        if old == value {
            return;
        }
        self.account_mut(address).storage.insert(key, value);
        self.journal.push(Change::Slot(*address, key, old));
    }

    pub fn transient(&self, address: &Address, key: &U256) -> U256 {
        match self.transient.get(&(*address, *key)) {
            Some(value) => *value,
            None => u256::ZERO,
        }
    }

    pub fn set_transient(&mut self, address: &Address, key: U256, value: U256) {
        let old = self.transient(address, &key);
        self.transient.insert((*address, key), value);
        self.journal.push(Change::Transient(*address, key, old));
    }

    // What the transaction has seen and done.

    /// Marks the address as accessed, and returns whether it was before.
    pub fn warm_address(&mut self, address: &Address) -> bool {
        if self.warm_addresses.contains(address) {
            return true;
        }
        self.warm_addresses.insert(*address);
        self.journal.push(Change::WarmAddress(*address));
        false
    }

    /// Marks the slot as accessed, and returns whether it was before.
    pub fn warm_slot(&mut self, address: &Address, key: &U256) -> bool {
        let slot = (*address, *key);
        if self.warm_slots.contains(&slot) {
            return true;
        }
        self.warm_slots.insert(slot);
        self.journal.push(Change::WarmSlot(*address, *key));
        false
    }

    pub fn mark_created(&mut self, address: &Address) {
        if !self.created.contains(address) {
            self.created.insert(*address);
            self.journal.push(Change::Created(*address));
        }
    }

    pub fn was_created(&self, address: &Address) -> bool {
        self.created.contains(address)
    }

    /// Marks the account for removal at the end of the transaction.
    pub fn mark_destroyed(&mut self, address: &Address) {
        if !self.destroyed.contains(address) {
            self.destroyed.insert(*address);
            self.journal.push(Change::Destroyed(*address));
        }
    }

    pub fn add_refund(&mut self, amount: i64) {
        self.refund += amount;
    }

    pub fn refund(&self) -> i64 {
        self.refund
    }

    pub fn add_log(&mut self, log: Log) {
        self.logs.push(log);
    }

    // Going back, and on to the next transaction.

    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            changes: self.journal.len(),
            logs: self.logs.len(),
            refund: self.refund,
        }
    }

    /// Undoes everything since `to`.
    pub fn revert(&mut self, to: &Snapshot) {
        while self.journal.len() > to.changes {
            if let Some(change) = self.journal.pop() {
                self.undo(change);
            }
        }
        self.logs.truncate(to.logs);
        self.refund = to.refund;
    }

    fn undo(&mut self, change: Change) {
        match change {
            Change::Account(address) => {
                self.accounts.insert(address, None);
            }
            Change::Balance(address, old) => self.existing(&address).balance = old,
            Change::Nonce(address, old) => self.existing(&address).nonce = old,
            Change::Code(address, old) => self.existing(&address).code = old,
            Change::Slot(address, key, old) => {
                self.existing(&address).storage.insert(key, old);
            }
            Change::Transient(address, key, old) => {
                self.transient.insert((address, key), old);
            }
            Change::WarmAddress(address) => {
                self.warm_addresses.remove(&address);
            }
            Change::WarmSlot(address, key) => {
                self.warm_slots.remove(&(address, key));
            }
            Change::Created(address) => {
                self.created.remove(&address);
            }
            Change::Destroyed(address) => {
                self.destroyed.remove(&address);
            }
        }
    }

    /// An account that was found or added before.
    fn existing(&mut self, address: &Address) -> &mut Account {
        self.accounts.get_mut(address).unwrap().as_mut().unwrap()
    }

    /// Ends the transaction: removes the accounts that it destroyed and those
    /// that it left empty, and returns its logs.
    pub fn finish_transaction(&mut self) -> Vec<Log> {
        for address in &self.destroyed {
            self.accounts.insert(*address, None);
        }
        for change in &self.journal {
            let address = match change {
                Change::Account(address) => address,
                Change::Balance(address, _) => address,
                Change::Nonce(address, _) => address,
                Change::Code(address, _) => address,
                _ => continue,
            };
            let is_empty = match self.accounts.get(address) {
                Some(Some(account)) => account.is_empty(),
                _ => false,
            };
            if is_empty {
                self.accounts.insert(*address, None);
            }
        }
        self.journal.clear();
        self.refund = 0;
        self.originals.clear();
        self.transient.clear();
        self.warm_addresses.clear();
        self.warm_slots.clear();
        self.created.clear();
        self.destroyed.clear();
        std::mem::take(&mut self.logs)
    }
}
