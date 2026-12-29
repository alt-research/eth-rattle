// The accounts, and what a transaction has done to them so far.
//
// They are in tries, and come from there when something first asks for them.
// `commit` puts them back. If a trie's node or some code is needed but isn't
// known, the state remembers that, and nothing that it says counts anymore.
//
// Every change goes into a journal, so that a call that fails can be undone
// by walking back over it.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use disk::{Disk, View};
use flat::{Change as FlatChange, Flat};
use hashes::{keccak256, keccak256_many};
use rlp::{Reader, put_bytes, put_list, put_u64, put_u256};
use threads::{Crew, Work};
use trie::{Changes, EMPTY_ROOT, Moved, Nodes, Reach, Reached, TrieError};
use u256::U256;

use crate::accesses::Accesses;
use crate::brake::Brake;
use crate::calls::DEPTH_LIMIT;
use crate::draft::{Ahead, Draft};
use crate::early::{Made, Making};
use crate::fill::Filler;
use crate::flats::{
    Step, encode_account, encode_slot, find_account, find_slot, flat_of, lose_storage, use_flat,
};
use crate::frame::Stack;
use crate::guesses::{Changed, Guesses, Writes};
use crate::jumps::destinations;
use crate::known::Known;
use crate::plan::{PLANNED_ROOT, Plan};
use crate::precompiles::is_precompile;
use crate::scout::{Caller, Errand, Errands, Guess, Quest, Scout, Slots};
use crate::starts::{Found, Starts};
use crate::steps::{Fast, MOST_CREDIT, WINDOW};
use crate::trace::{Trace, TracedAccount};
use crate::ways::{Walker, Ways};
use crate::{Address, Fork, Halt, Hash};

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
    /// Those that may have been written. The others don't have to go back to the tries.
    written: BTreeSet<U256>,
    /// Whether anything of the account may be different since the last commit.
    is_changed: bool,
}

impl Account {
    fn new() -> Account {
        Account {
            nonce: 0,
            balance: u256::ZERO,
            code: EMPTY_CODE,
            storage: BTreeMap::new(),
            storage_root: EMPTY_ROOT,
            written: BTreeSet::new(),
            is_changed: true,
        }
    }

    /// What the trie has of it, with the root that its storage had after the last commit.
    fn encoded(&self, code_hash: Hash) -> Encoded {
        Encoded {
            nonce: self.nonce,
            balance: self.balance,
            storage_root: self.storage_root,
            code_hash,
        }
    }

    /// Whether EIP-161 calls for its removal, if something touches it.
    fn is_empty(&self) -> bool {
        self.nonce == 0 && self.balance.is_zero() && self.code == EMPTY_CODE
    }
}

/// An account as it is in the trie.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Encoded {
    pub nonce: u64,
    pub balance: U256,
    pub storage_root: Hash,
    pub code_hash: Hash,
}

impl Encoded {
    pub fn new() -> Encoded {
        Encoded {
            nonce: 0,
            balance: u256::ZERO,
            storage_root: EMPTY_ROOT,
            code_hash: EMPTY_CODE_HASH,
        }
    }
}

impl Default for Encoded {
    fn default() -> Encoded {
        Encoded::new()
    }
}

/// Where to begin with some changes of a trie, and what of them is left to do then.
fn begin(
    ahead: Option<&Arc<Ahead>>,
    root: Hash,
    changes: Changes,
    nodes: &mut Nodes,
) -> Result<(Hash, Changes), TrieError> {
    let rest = match ahead {
        Some(ahead) => ahead.rest(&root, &changes, nodes)?,
        None => None,
    };
    Ok(rest.unwrap_or((root, changes)))
}

/// An account as the trie of all has it.
pub(crate) fn encode_for_tries(account: &Encoded) -> Vec<u8> {
    // At most 9, 33 and two times 33 bytes.
    let mut fields = Vec::with_capacity(108);
    put_u64(&mut fields, account.nonce);
    put_u256(&mut fields, &account.balance);
    put_bytes(&mut fields, &account.storage_root);
    put_bytes(&mut fields, &account.code_hash);
    let mut encoded = Vec::with_capacity(fields.len() + 2);
    put_list(&mut encoded, &fields);
    encoded
}

/// A slot as the trie of a storage has it, which is nothing for zero.
pub(crate) fn encode_slot_for_tries(value: &U256) -> Vec<u8> {
    let mut encoded = Vec::new();
    if !value.is_zero() {
        put_u256(&mut encoded, value);
    }
    encoded
}

/// Names to hash, as pieces of `NAMES_AT_ONCE`.
struct Naming<const N: usize>(Vec<[u8; N]>);

impl<const N: usize> Work for Naming<N> {
    type Own = ();
    type Done = Vec<Hash>;

    fn start(&self) {}

    fn piece(&self, _: &mut (), index: usize) -> Vec<Hash> {
        let names = self.0.chunks(NAMES_AT_ONCE).nth(index).unwrap_or_default();
        let names: Vec<&[u8]> = names.iter().map(|name| &name[..]).collect();
        keccak256_many(&names)
    }
}

/// The hashes of all names, in order.
fn hash_all<const N: usize>(names: Vec<[u8; N]>, crew: Option<&Arc<Crew>>) -> Vec<Hash> {
    let pieces = names.len().div_ceil(NAMES_AT_ONCE);
    let naming = Arc::new(Naming(names));
    match crew {
        Some(crew) => crew.share_out(naming, pieces, NAMING_THREADS).concat(),
        None => (0..pieces)
            .flat_map(|index| naming.piece(&mut (), index))
            .collect(),
    }
}

/// Whether an account may be different from what the tries have. If there is none now, there may
/// have been one.
fn has_changed(account: &Option<Account>) -> bool {
    match account {
        Some(account) => account.is_changed || !account.written.is_empty(),
        None => true,
    }
}

pub(crate) fn read_account(
    nodes: &mut Nodes,
    root: &Hash,
    address: &Address,
) -> Result<Option<Encoded>, TrieError> {
    let hash = keccak256(address);
    let found = find_account(nodes, root, &hash);
    if let Some(account) = flat::fast(nodes.is_checked(), &found) {
        return Ok(account.clone());
    }
    let account = read_account_in_tries(nodes, root, &hash)?;
    nodes.compare(found.map(|found| found == account));
    Ok(account)
}

pub(crate) fn read_account_in_tries(
    nodes: &mut Nodes,
    root: &Hash,
    address: &Hash,
) -> Result<Option<Encoded>, TrieError> {
    let raw = match nodes.get_with_root(root, address, storage_of)? {
        Some(raw) => raw,
        None => return Ok(None),
    };
    Ok(Some(decode_account(&raw)?))
}

/// An account as the tries have it.
pub(crate) fn decode_account(raw: &[u8]) -> Result<Encoded, TrieError> {
    let mut reader = Reader::of_list(raw)?;
    let account = Encoded {
        nonce: reader.u64()?,
        balance: reader.u256()?,
        storage_root: reader.hash()?,
        code_hash: reader.hash()?,
    };
    reader.finish()?;
    Ok(account)
}

/// A slot in the state with this root, of an account whose storage has the root `storage` there.
pub(crate) fn read_slot(
    nodes: &mut Nodes,
    root: &Hash,
    address: &Address,
    storage: &Hash,
    key: &U256,
) -> Result<U256, TrieError> {
    if *storage == EMPTY_ROOT {
        return Ok(u256::ZERO);
    }
    let hash = keccak256(&key.to_be_bytes());
    let found = find_slot(nodes, root, address, &hash);
    if let Some(&value) = flat::fast(nodes.is_checked(), &found) {
        return Ok(value);
    }
    let value = match nodes.get(storage, &hash)? {
        Some(raw) => decode_slot(&raw)?,
        None => u256::ZERO,
    };
    nodes.compare(found.map(|found| found == value));
    Ok(value)
}

/// What a leaf of an account's storage holds. No trie has one for zero, and nothing may follow.
pub(crate) fn decode_slot(raw: &[u8]) -> Result<U256, TrieError> {
    let mut reader = Reader::new(raw);
    let value = reader.u256()?;
    reader.finish()?;
    if value.is_zero() {
        return Err(TrieError::Node);
    }
    Ok(value)
}

#[derive(Debug)]
pub struct Code {
    pub bytes: Vec<u8>,
    pub hash: Hash,
    /// One bit for each byte, set at the valid destinations of a jump.
    destinations: Vec<u64>,
    /// How far from the start of each window of the faster form its first instruction is.
    firsts: Vec<u8>,
    /// Whether there are just no bytes because they aren't known.
    is_missing: bool,
    /// The form that runs faster, once some run has come here.
    fast: OnceLock<Fast>,
    /// Whether somebody has made it or asked for it since the last look, on any thread.
    was_used: AtomicBool,
}

/// Codes by their hashes.
pub(crate) type Shelf = BTreeMap<Hash, Arc<Code>>;

/// A code that the state has. Other threads may have it too.
#[derive(Clone, Debug)]
struct Held {
    code: Arc<Code>,
    is_saved: bool,
    /// How often it was in use when `trim_codes` had to choose, where later times count for more.
    uses: u32,
}

impl Held {
    fn new(code: Code) -> Held {
        Held {
            code: Arc::new(code),
            is_saved: false,
            uses: 0,
        }
    }
}

impl Code {
    pub(crate) fn new(bytes: Vec<u8>, hash: Hash) -> Code {
        let (destinations, firsts) = destinations(&bytes);
        Code {
            destinations,
            firsts,
            bytes,
            hash,
            is_missing: false,
            fast: OnceLock::new(),
            was_used: AtomicBool::new(false),
        }
    }

    /// About how many bytes of memory it takes.
    fn size(&self) -> usize {
        let places = std::mem::size_of::<u64>() * self.destinations.len() + self.firsts.len();
        let fast = self.fast.get().map_or(0, Fast::size);
        std::mem::size_of::<Code>() + self.bytes.len() + places + fast
    }

    /// Notes that somebody needs it. Many threads can do so for the same code.
    fn note_use(&self) {
        if !self.was_used.load(Ordering::Relaxed) {
            self.was_used.store(true, Ordering::Relaxed);
        }
    }

    /// The form that runs faster, of which each window is made once it is worth it.
    pub(crate) fn fast(&self) -> &Fast {
        self.fast.get_or_init(|| Fast::new(self.bytes.len()))
    }

    /// Where the first instruction of a window of that form starts.
    pub(crate) fn first_in_window(&self, start: usize) -> usize {
        start + self.firsts[start / WINDOW] as usize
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

/// How often runs come to a window of some code before it is worth the faster form.
const HOT_AFTER: u64 = 8;

/// How many stacks of 32 KB each thread keeps for later frames. A new one takes as long as
/// thousands of gas, and a call pays for 100. So a block keeps all that it has had at once.
const MOST_STACKS: usize = DEPTH_LIMIT + 1;

/// How many of them stay for the next block.
const KEPT_STACKS: usize = 32;

/// How many bytes codes may take in memory with all that belongs to them, but for those that aren't
/// on disk yet. Then at least half of that goes. They come back from the disk when somebody needs them.
const MOST_CODE: usize = 256 << 20;

/// What one use counts, see `Held`. It halves each time.
const USE: u32 = 1 << 16;

/// The root of an encoded account's storage, and the hash of its code.
pub fn parts_of(account: &[u8]) -> Result<(Hash, Hash), TrieError> {
    let mut reader = Reader::of_list(account)?;
    reader.u64()?;
    reader.u256()?;
    Ok((reader.hash()?, reader.hash()?))
}

/// The root of an encoded account's storage.
pub fn storage_of(account: &[u8]) -> Result<Hash, TrieError> {
    Ok(parts_of(account)?.0)
}

/// The name on disk for code that could also be a node of a trie. Anyone can make such
/// code. Under its hash it would count as that node, with all that is below it.
pub fn other_name(hash: &Hash) -> Hash {
    let mut name = *hash;
    for byte in &mut name {
        *byte = !*byte;
    }
    name
}

/// Code from the disk. If a node with its hash is there, that has the same bytes.
pub(crate) fn read_code(nodes: &Nodes, hash: &Hash) -> Result<Vec<u8>, TrieError> {
    match nodes.read(hash) {
        Err(TrieError::Missing(_)) => match nodes.read_code_at(&other_name(hash), hash) {
            Err(TrieError::Missing(_)) => Err(TrieError::Missing(*hash)),
            found => found,
        },
        found => found,
    }
}

/// Puts some code on a disk, if it isn't there yet.
pub fn write_code(disk: &mut Disk, hash: &Hash, bytes: &[u8]) -> Result<(), String> {
    let name = code_name(hash, bytes);
    if disk.has(&name)? {
        Ok(())
    } else {
        disk.add(&name, bytes).map(|_| ())
    }
}

/// What a code is called on disk. A node with the same hash has the same bytes, so a code
/// that is also a node gets another name.
fn code_name(hash: &Hash, bytes: &[u8]) -> Hash {
    if trie::is_node(bytes) {
        other_name(hash)
    } else {
        *hash
    }
}

/// What `State::start_save` has begun, to go on with without the state.
pub struct Saving {
    disk: Disk,
    nodes: Nodes,
    root: Hash,
    codes: Vec<Arc<Code>>,
    flat: Option<Arc<Flat>>,
}

impl Saving {
    /// Writes the state to the disk, with a text that says what it is. This can take long.
    pub fn run(mut self, label: &[u8]) -> Result<Saved, String> {
        let written = self
            .nodes
            .write(&mut self.disk, &self.root, Some(storage_of))?;
        let mut codes = Vec::with_capacity(self.codes.len());
        for code in &self.codes {
            write_code(&mut self.disk, &code.hash, &code.bytes)?;
            codes.push(code.hash);
        }
        // Once the tries have a new state, a start needs the flat state for it too. If this
        // fails, only the flat state is gone, and says why.
        if let Some(flat) = &self.flat {
            let _ = flat.save(&self.root);
        }
        self.disk.commit(label)?;
        Ok(Saved {
            root: self.root,
            disk: self.disk,
            written,
            codes,
        })
    }
}

/// What `Saving` has done.
pub struct Saved {
    root: Hash,
    disk: Disk,
    written: Vec<Hash>,
    codes: Vec<Hash>,
}

/// What `State::start_keep` has begun, to go on with without the state.
#[derive(Debug)]
pub struct Keeping {
    reach: Reach,
    roots: Vec<Hash>,
    written: Vec<Hash>,
}

impl Keeping {
    /// Finds the nodes in memory that states with these roots need.
    pub fn run(mut self) -> Result<Reached, Unknown> {
        self.reach.leave_out(self.written);
        for root in &self.roots {
            let accounts = self.reach.reach(root).map_err(Unknown::Trie)?;
            for account in accounts {
                let (storage_root, _) = parts_of(&account).map_err(Unknown::Trie)?;
                self.reach.reach(&storage_root).map_err(Unknown::Trie)?;
            }
        }
        Ok(self.reach.end())
    }
}

/// The same for a view of a disk.
pub fn view_has_code(view: &View, hash: &Hash) -> Result<bool, String> {
    Ok(view.find(hash)?.is_some() || view.find(&other_name(hash))?.is_some())
}

/// Whether some code is on a disk.
pub fn has_code(disk: &Disk, hash: &Hash) -> Result<bool, String> {
    // A node with the same hash has the same bytes.
    Ok(disk.has(hash)? || disk.has(&other_name(hash))?)
}

/// The place of the code with no bytes.
pub const EMPTY_CODE: usize = 0;

pub const EMPTY_CODE_HASH: Hash = [
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0,
    0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
];

/// The contract for RIPEMD-160. On mainnet, block 2675119 removed its empty
/// account after the only call to it had failed, so that this is a rule now.
/// How many names one thread hashes at a time.
const NAMES_AT_ONCE: usize = 128;
/// How many threads hash the names of a block.
const NAMING_THREADS: usize = 8;

const RIPEMD160: Address = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3];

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
    Vouch(Address, U256, U256),
    WarmAddress(Address),
    WarmSlot(Address, U256),
    Created(Address),
    Destroyed(Address),
    /// All slots, with the root of those that weren't looked at.
    Storage(Address, BTreeMap<U256, U256>, Hash),
    /// What the account was about to delegate to.
    Delegation(Address, Option<Address>),
    Approval(Approval),
    Pool(u64),
    /// The state gas of one of the transaction's frames.
    StateGas(usize, u64),
    SlotPayer(Address, U256, Option<usize>),
}

/// What the accounts have agreed to in a frame transaction, from EIP-8141.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Approval {
    /// Whether the sender lets the transaction act for it.
    pub execution: bool,
    /// Who pays for the gas.
    pub payer: Option<Address>,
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

/// What a commit has done.
#[derive(Clone, Debug)]
pub struct Commit {
    /// The roots of the state before and after it.
    pub before: Hash,
    pub after: Hash,
    /// All accounts that it has changed, and maybe others.
    pub accounts: Vec<Address>,
}

#[derive(Clone, Debug)]
pub struct State {
    nodes: Nodes,
    /// Where the accounts are that nothing has asked for since the last commit.
    root: Hash,
    last_commit: Option<Commit>,
    /// What the flat state doesn't know yet of the commits since `publish`, if there is one.
    steps: Vec<Step>,
    /// The same for the state that `join` has made.
    joined: Vec<FlatChange>,
    /// The accounts whose storage may have gone since the last commit, with its root before.
    lost: BTreeMap<Address, Hash>,
    /// The others, with nothing for those that don't exist.
    accounts: BTreeMap<Address, Option<Account>>,
    /// The first thing that was needed and isn't known.
    problem: Option<Unknown>,
    codes: Vec<Held>,
    /// Where each hash is in `codes`.
    places: BTreeMap<Hash, usize>,
    /// The same codes for states on other threads, and where those are that it lacks.
    shelf: Arc<Shelf>,
    off_shelf: Vec<usize>,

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
    /// Accounts that have lost slots in this transaction.
    cleared: BTreeSet<Address>,
    /// Whether something has touched the account of RIPEMD-160's contract, even
    /// in a call that failed.
    touched_ripemd: bool,
    /// What accounts will delegate to when the call ends, from EIP-7851.
    delegations: BTreeMap<Address, Address>,
    /// The signatures that accounts vouch for, from EIP-8565. Unlike transient
    /// storage, these last for all frames of a transaction.
    vouches: BTreeMap<(Address, U256), U256>,

    // For the frames of EIP-8141.
    approval: Approval,
    /// What the frame under way has left to pay for what adds to the state.
    pool: u64,
    /// What each frame has used of that.
    state_gas: Vec<u64>,
    /// Which frame has paid for each new slot.
    slot_payers: BTreeMap<(Address, U256), usize>,

    /// What the block does, if somebody wants to know.
    accesses: Option<Accesses>,
    /// Where to write down what the transaction does, if somebody wants to see it.
    pub trace: Option<Box<Trace>>,
    /// What can stop calls, if they aren't part of a block.
    pub brake: Option<Box<Brake>>,
    /// How often runs come to a window of some code before it gets its faster form. With 0
    /// that is at the first time, and with `u64::MAX` never. Both give the same.
    pub hot_after: u64,
    /// How much of the faster form may still be made, in runs without it.
    pub(crate) credit: i64,
    /// Those that no frame uses now.
    stacks: Vec<Stack>,

    /// How much of `codes` belongs to accounts in the tries.
    kept_codes: usize,
    /// See `MOST_CODE`.
    most_code: usize,
    /// How many bytes of code have come since the last look at all of them.
    new_code: usize,
    /// The same from before the trial under way.
    codes_before: Option<usize>,
    /// Which precompiled contract runs at an address, or that none does. Only a
    /// call that isn't a transaction can want that.
    moved: BTreeMap<Address, Option<Address>>,
    /// Whether ether that moves leaves a log before Amsterdam too.
    shows_ether: bool,
    /// What the instructions name of the state, if somebody wants to know.
    uses: Option<Uses>,
    /// What was read, if somebody wants a witness of that.
    read: Option<Reads>,
    /// What the accounts hold before each part of a block, if this is for one thread that
    /// runs some of them, and the part under way.
    plan: Option<Arc<Plan>>,
    part: u64,
    /// Whether something has asked for what isn't in the plan.
    is_off_plan: bool,
    /// The hashes of the codes that are on their way to the disk.
    /// What somebody has read of the state with this root already. Unlike a plan, it says
    /// nothing about what comes later.
    ahead: Option<(Hash, Arc<Plan>)>,
    /// What the transaction under way has found, if it runs ahead of its block.
    starts: Option<Starts>,
    /// What precompiled contracts have given in the block, if several threads run it. This is
    /// for one block, since other forks have other prices.
    pub known: Option<Arc<Known>>,
    /// The slots that threads have read for this block, if others may need them too.
    pub slots: Option<Arc<Slots>>,
    /// Calls a scout if this waits for too many slots.
    pub caller: Option<Caller>,
    /// Whether to note which slots each transaction writes to, and those of the last one.
    pub notes_writes: bool,
    wrote: BTreeSet<(Address, U256)>,
    /// Where to say what the root after this block will need, if threads read that ahead.
    pub ways: Option<Arc<Ways>>,
    /// Set while this only looks for the slots that a transaction reads.
    scout: Option<Scout>,
}

/// What a transaction leaves that ran ahead of its block, with all that this rests on.
#[derive(Debug)]
pub struct Left {
    starts: Starts,
    /// All accounts that it has looked at, as they are after it, with their codes.
    accounts: Vec<(Address, Option<(Account, Held)>)>,
}

impl Left {
    fn writes(&self) -> Writes {
        let mut writes = Vec::new();
        for (address, found) in &self.accounts {
            let (Some((account, _)), Some(start)) = (found, self.starts.accounts.get(address))
            else {
                continue;
            };
            for slot in &start.slots {
                match account.storage.get(&slot.key) {
                    Some(now) if *now != slot.value => writes.push((*address, slot.key, *now)),
                    _ => {}
                }
            }
        }
        writes
    }

    /// Shows what this leaves to the transactions after it, instead of what `old` does. Says
    /// whether that is something else.
    pub fn show(&self, old: Option<&Left>) -> bool {
        let Some((guesses, index)) = &self.starts.guesses else {
            return false;
        };
        let changes = old.map(Left::changes).unwrap_or_default();
        guesses.note_accounts(*index, changes, self.changes());
        let old = old.map(Left::writes).unwrap_or_default();
        guesses.replace(*index, &old, &self.writes())
    }

    /// The accounts that are different after it, with the roots that their storages had before.
    fn changes(&self) -> Vec<Changed> {
        let mut changes = Vec::new();
        for (address, found) in &self.accounts {
            let Some((account, held)) = found.as_ref().filter(|(account, _)| account.is_changed)
            else {
                continue;
            };
            let start = self.starts.accounts.get(address);
            let before = start.and_then(|start| start.account.as_ref());
            let had = before.map(|before| before.balance).unwrap_or_default();
            changes.push(Changed {
                address: *address,
                account: account.encoded(held.code.hash),
                added: account.balance.wrapping_sub(&had),
                has_nonce: start.is_none_or(|start| start.has_nonce),
            });
        }
        changes
    }

    /// Whether others have since shown that a slot will hold something else than this has
    /// found there.
    pub fn has_become_old(&mut self) -> bool {
        self.starts.has_become_old()
    }
}

/// The places of contracts' code that was read, and the lowest number of a block whose
/// hash was.
#[derive(Clone, Debug, Default)]
struct Reads {
    codes: BTreeSet<usize>,
    /// How many accounts have got each code since then. Nobody has to look such a code up.
    written: BTreeMap<usize, usize>,
    oldest: Option<u64>,
}

/// Those parts of a state that something needs. Whoever has the state's root can check
/// them, since all go by their hashes.
#[derive(Clone, Debug, Default)]
pub struct Witness {
    /// Nodes of the tries.
    pub nodes: Vec<Vec<u8>>,
    pub codes: Vec<Vec<u8>>,
    /// The lowest number of a block whose hash something has asked for.
    pub oldest: Option<u64>,
    /// The headers of the parent and of the blocks before it down to that one, encoded.
    /// Only whoever knows the chain can add them.
    pub headers: Vec<Vec<u8>>,
}

/// Accounts and slots that a call has used.
#[derive(Clone, Debug, Default)]
pub struct Uses {
    pub addresses: BTreeSet<Address>,
    pub slots: BTreeSet<(Address, U256)>,
}

impl Default for State {
    fn default() -> State {
        State::new()
    }
}

/// What each thread that runs some parts of a block makes its own state from. That takes a
/// while, since it opens files, so each thread does it for itself.
pub struct Lead {
    nodes: Nodes,
    root: Hash,
    plan: Arc<Plan>,
}

impl Lead {
    /// A state for one thread, while the block is under way.
    pub fn follow(&self) -> State {
        let mut state = State::new();
        state.nodes = self.nodes.share_on();
        state.root = self.root;
        state.plan = Some(Arc::clone(&self.plan));
        state
    }

    /// The nodes for one thread, and the root of the state.
    pub(crate) fn nodes(&self) -> (Nodes, Hash) {
        (self.nodes.share_on(), self.root)
    }
}

impl State {
    pub fn new() -> State {
        let mut places = BTreeMap::new();
        places.insert(EMPTY_CODE_HASH, EMPTY_CODE);
        State {
            nodes: Nodes::new(),
            root: EMPTY_ROOT,
            last_commit: None,
            steps: Vec::new(),
            joined: Vec::new(),
            lost: BTreeMap::new(),
            accounts: BTreeMap::new(),
            problem: None,
            codes: vec![Held::new(Code::new(Vec::new(), EMPTY_CODE_HASH))],
            places,
            shelf: Arc::new(Shelf::new()),
            off_shelf: Vec::new(),
            journal: Vec::new(),
            logs: Vec::new(),
            refund: 0,
            originals: BTreeMap::new(),
            transient: BTreeMap::new(),
            warm_addresses: BTreeSet::new(),
            warm_slots: BTreeSet::new(),
            created: BTreeSet::new(),
            destroyed: BTreeSet::new(),
            cleared: BTreeSet::new(),
            touched_ripemd: false,
            delegations: BTreeMap::new(),
            vouches: BTreeMap::new(),
            approval: Approval::default(),
            pool: 0,
            state_gas: Vec::new(),
            slot_payers: BTreeMap::new(),
            accesses: None,
            trace: None,
            brake: None,
            hot_after: HOT_AFTER,
            credit: MOST_CREDIT,
            stacks: Vec::new(),
            kept_codes: 1,
            most_code: MOST_CODE,
            new_code: 0,
            codes_before: None,
            moved: BTreeMap::new(),
            shows_ether: false,
            uses: None,
            read: None,
            plan: None,
            part: 0,
            is_off_plan: false,
            ahead: None,
            starts: None,
            known: None,
            slots: None,
            caller: None,
            notes_writes: false,
            wrote: BTreeSet::new(),
            ways: None,
            scout: None,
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
        state.kept_codes = state.codes.len();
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
                written: storage.keys().copied().collect(),
                storage,
                storage_root: EMPTY_ROOT,
                is_changed: true,
            }),
        );
    }

    // Between the tries and the accounts.

    fn read_account(&mut self, address: &Address) -> Result<Option<Account>, TrieError> {
        if self.ends_reads() {
            return Ok(None);
        }
        let planned = match &self.plan {
            Some(plan) => plan.account(address, self.part, &mut self.nodes, &self.root)?,
            None => None,
        };
        let found = match planned {
            Some(found) => found,
            None => {
                self.is_off_plan |= self.plan.is_some();
                match self.ahead().and_then(|ahead| ahead.read_account(address)) {
                    Some(found) => found.clone(),
                    None => match self.read_account_once(address)? {
                        Some(found) => found,
                        None => return Ok(None),
                    },
                }
            }
        };
        if let Some(starts) = &mut self.starts {
            starts.add(address, found.clone());
        }
        Ok(found.map(|encoded| Account {
            nonce: encoded.nonce,
            balance: encoded.balance,
            code: self.place_of(encoded.code_hash),
            storage: BTreeMap::new(),
            storage_root: encoded.storage_root,
            written: BTreeSet::new(),
            is_changed: false,
        }))
    }

    /// What a slot holds that nothing has asked for yet, in the storage with this root.
    fn read_slot(&mut self, address: &Address, root: &Hash, key: &U256) -> Result<U256, TrieError> {
        if self.ends_reads() {
            return Ok(u256::ZERO);
        }
        let mut root = *root;
        if root == PLANNED_ROOT {
            if let Some(plan) = &self.plan {
                let (nodes, before) = (&mut self.nodes, &self.root);
                if let Some(value) = plan.slot(address, key, self.part, nodes, before)? {
                    return Ok(value);
                }
                self.is_off_plan = true;
                root = match plan.first(address, nodes, before)? {
                    Some(Some(account)) => account.storage_root,
                    _ => EMPTY_ROOT,
                };
            }
        }
        if let Some(value) = self
            .ahead()
            .and_then(|ahead| ahead.read_slot(address, &root, key))
        {
            return Ok(value);
        }
        // A witness needs the nodes too.
        let slots = match &self.slots {
            Some(slots) if self.read.is_none() && root != EMPTY_ROOT => slots,
            _ => return read_slot(&mut self.nodes, &self.root, address, &root, key),
        };
        let name = (*address, root, *key);
        if let Some(value) = slots.get(&name) {
            return Ok(value);
        }
        if let Some(scout) = &mut self.scout {
            return Ok(scout.ask(name));
        }
        let start = Instant::now();
        let value = read_slot(&mut self.nodes, &self.root, address, &root, key)?;
        slots.add(name, value);
        if let Some(caller) = &mut self.caller {
            caller.has_waited(start.elapsed());
        }
        Ok(value)
    }

    // Scouts.

    /// Reads an account unless another thread has. Gives nothing for one that a scout skips.
    fn read_account_once(
        &mut self,
        address: &Address,
    ) -> Result<Option<Option<Encoded>>, TrieError> {
        let slots = match &self.slots {
            Some(slots) if self.read.is_none() => Some(Arc::clone(slots)),
            _ => None,
        };
        let Some(slots) = slots else {
            return read_account(&mut self.nodes, &self.root, address).map(Some);
        };
        if let Some(found) = slots.account(&self.root, address) {
            return Ok(Some(found));
        }
        if let Some(scout) = &mut self.scout {
            if scout.skips(address) {
                return Ok(None);
            }
        }
        let since = Instant::now();
        let found = read_account(&mut self.nodes, &self.root, address)?;
        slots.add_account(&self.root, address, &found);
        if let Some(caller) = &mut self.caller {
            caller.has_waited(since.elapsed());
        }
        Ok(Some(found))
    }

    /// From now on, this takes a guess for what nobody has read yet, and notes that. So nothing
    /// that it does counts.
    pub fn start_scouting(&mut self, guess: Guess, errands: &Arc<Errands>, quest: &Arc<Quest>) {
        self.scout = Some(Scout::new(guess, errands, quest));
    }

    pub(crate) fn is_scouting(&self) -> bool {
        self.scout.is_some()
    }

    /// Whether a scout has made something up in this run.
    pub(crate) fn has_guessed(&self) -> bool {
        self.scout.as_ref().is_some_and(Scout::has_guessed)
    }

    /// Says how far to wait for what the scout has asked for, or nothing if it has known all.
    pub fn end_scouting(&mut self) -> Option<usize> {
        let scout = self.scout.take()?;
        scout.has_guessed().then(|| scout.end_of_wait())
    }

    /// Tells a scout which place in a code reads the next slot.
    pub(crate) fn start_place(&mut self, code: usize, at: usize) {
        if let Some(scout) = &mut self.scout {
            scout.start(code, at);
        }
    }

    /// Tells it what that slot holds.
    pub(crate) fn end_place(&mut self, value: &U256) {
        if let Some(scout) = &mut self.scout {
            scout.end(value);
        }
    }

    /// Reads an account for the others, and its code.
    fn fetch_account(&mut self, address: &Address) {
        if self.slots.is_some() && !self.ends_reads() && self.read_account(address).is_ok() {
            self.code_of(address);
        }
    }

    /// An account as of the last commit.
    pub(crate) fn encoded_account(
        &mut self,
        address: &Address,
    ) -> Result<Option<Encoded>, TrieError> {
        Ok(self.read_account_once(address)?.flatten())
    }

    /// The same state for a scout, or for a thread that only reads.
    pub fn share_on(&self) -> State {
        let mut state = State::new();
        state.nodes = self.nodes.share_on();
        state.root = self.root;
        state.shelf = Arc::clone(&self.shelf);
        state.slots = self.slots.clone();
        state.known = self.known.clone();
        state.brake = self.brake.clone();
        state
    }

    /// What `share` has given, for one more thread. Nothing may have changed there.
    pub fn lend(&self) -> State {
        let mut state = State::new();
        state.nodes = self.nodes.share_on();
        state.root = self.root;
        state.shelf = Arc::clone(&self.shelf);
        state
    }

    /// The same for a thread that only reads what the next root needs.
    pub fn walker(&self) -> Walker {
        Walker::new(self.nodes.share_on(), self.root)
    }

    /// Reads what is left of what the next root needs, with those that have begun.
    pub fn end_walks(&self) {
        if let (Some(ways), Ok(nodes)) = (&self.ways, self.nodes.share()) {
            Walker::new(nodes, self.root).end(ways);
        }
    }

    /// Says that something will change. With made-up values, that means nothing.
    fn note_way(&self, address: &Address, key: Option<U256>) {
        if let (Some(ways), None) = (&self.ways, &self.scout) {
            ways.add((*address, key));
        }
    }

    /// Takes what the threads have found so far that read ahead for the root.
    pub fn end_ways(&mut self) {
        if let Some(ways) = self.ways.take() {
            self.nodes.add_roots(ways.roots());
        }
    }

    /// Reads something for others. If that fails, whoever needs it finds out.
    pub fn fetch(&mut self, errand: &Errand) {
        let name = match errand {
            Errand::Slot(name) => *name,
            Errand::Account(address) => return self.fetch_account(address),
            Errand::SlotOf(address, key) => {
                self.fetch_account(address);
                match self.encoded_account(address) {
                    Ok(Some(account)) => (*address, account.storage_root, *key),
                    _ => return,
                }
            }
        };
        let (address, storage, key) = &name;
        if let (Some(slots), false) = (&self.slots, self.ends_reads()) {
            if slots.get(&name).is_some() {
                return;
            }
            if let Ok(value) = read_slot(&mut self.nodes, &self.root, address, storage, key) {
                slots.add(name, value);
            }
        }
    }

    /// Whether a brake is on.
    pub(crate) fn must_stop(&mut self) -> bool {
        let Some(brake) = &mut self.brake else {
            return false;
        };
        if brake.looks_at_others() {
            brake.was_old = self.starts.as_mut().is_some_and(Starts::has_become_old);
        }
        brake.is_on()
    }

    /// Whether this is only for a transaction that ran ahead of its block, which is over.
    fn ends_reads(&self) -> bool {
        match &self.brake {
            Some(brake) => brake.ends_reads(),
            None => false,
        }
    }

    /// What has been read of this state already.
    fn ahead(&self) -> Option<&Plan> {
        match &self.ahead {
            // A witness needs the nodes too.
            Some((root, plan)) if *root == self.root && self.read.is_none() => Some(plan.as_ref()),
            _ => None,
        }
    }

    /// Takes what a plan has read of the state as of the last commit, so that nobody has to
    /// read it once more.
    pub fn use_ahead(&mut self, plan: &Arc<Plan>) {
        self.ahead = Some((self.root, Arc::clone(plan)));
    }

    /// Remembers that something isn't known.
    pub fn note(&mut self, problem: Unknown) {
        if self.problem.is_none() {
            self.problem = Some(problem);
        }
    }

    /// The account, if it exists.
    fn find(&mut self, address: &Address) -> Option<&mut Account> {
        if let Some(accesses) = &mut self.accesses {
            accesses.see(address);
        }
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

    /// Puts what is in memory together, when no other thread has any of it.
    pub fn settle(&mut self) {
        self.nodes.settle();
    }

    /// Puts the accounts into the tries, and returns the new root. No
    /// transaction may be under way.
    pub fn commit(&mut self) -> Result<Hash, Unknown> {
        self.commit_from(None)
    }

    /// The same, where most of the work may be done already. The root has to be the one that
    /// comes with a draft, or this doesn't use it.
    pub fn commit_from(&mut self, draft: Option<(Draft, Hash)>) -> Result<Hash, Unknown> {
        if let Some(problem) = self.problem {
            return Err(problem);
        }
        self.update_tries(draft).map_err(Unknown::Trie)
    }

    /// The hashes of the addresses of all accounts that may have changed, and of the numbers of
    /// all slots that were written, in the order in which they are here.
    fn changed_names(&self) -> (Vec<Hash>, Vec<Hash>) {
        let mut addresses = Vec::with_capacity(self.accounts.len());
        let mut keys = Vec::new();
        for (address, account) in &self.accounts {
            if has_changed(account) {
                addresses.push(*address);
            }
            if let Some(account) = account {
                let written = account.written.iter();
                let there = written.filter(|key| account.storage.contains_key(*key));
                keys.extend(there.map(|key| key.to_be_bytes()));
            }
        }
        let crew = self.nodes.crew();
        (hash_all(addresses, crew), hash_all(keys, crew))
    }

    /// Takes threads that wait for work, which help to commit.
    pub fn set_crew(&mut self, crew: &Arc<Crew>) {
        self.nodes.set_crew(crew);
    }

    /// Adds the tries with all that has changed since the last commit, from those that somebody has
    /// made ahead. Returns the new root, and what is different in a flat state.
    pub(crate) fn make_tries(
        &mut self,
        storages: &BTreeMap<Address, Arc<Ahead>>,
        top: Option<&Arc<Ahead>>,
        flat: &Option<Arc<Flat>>,
    ) -> Result<(Hash, Vec<FlatChange>), TrieError> {
        let mut flat_changes = Vec::new();
        let (names, slots) = self.changed_names();
        let mut hashes = names.iter();
        let mut slot_hashes = slots.iter();
        let mut tries = Vec::new();
        let mut places = Vec::new();
        for (address, account) in &self.accounts {
            if !has_changed(account) {
                continue;
            }
            let hash = hashes.next().copied().unwrap_or_default();
            let Some(account) = account else {
                continue;
            };
            let mut slots = Vec::with_capacity(account.written.len());
            for key in &account.written {
                // Those from before its storage was cleared aren't there any more.
                if let Some(value) = account.storage.get(key) {
                    let slot = slot_hashes.next().copied().unwrap_or_default();
                    if let Some(flat) = &flat {
                        flat_changes.push(FlatChange {
                            key: flat.slot(&hash, &slot),
                            value: encode_slot(value),
                        });
                    }
                    slots.push((slot.to_vec(), encode_slot_for_tries(value)));
                }
            }
            if !slots.is_empty() {
                let ahead = storages.get(address);
                tries.push(begin(ahead, account.storage_root, slots, &mut self.nodes)?);
                places.push(*address);
            }
        }
        let roots = self.nodes.update_all(tries)?;
        let mut roots = places.iter().zip(roots).peekable();
        let mut hashes = names.iter();
        let mut changes = Vec::with_capacity(names.len());
        for (address, found) in &self.accounts {
            if !has_changed(found) {
                continue;
            }
            let hash = hashes.next().copied().unwrap_or_default();
            let mut encoded = Vec::new();
            let mut flat_value = None;
            if let Some(account) = found {
                if !account.is_changed {
                    continue;
                }
                let mut now = account.encoded(self.codes[account.code].code.hash);
                if let Some((_, root)) = roots.next_if(|(place, _)| *place == address) {
                    now.storage_root = root;
                }
                encoded = encode_for_tries(&now);
                if flat.is_some() {
                    flat_value = Some(encode_account(&now));
                }
            }
            if let Some(flat) = &flat {
                flat_changes.push(FlatChange {
                    key: flat.account(&hash),
                    value: flat_value,
                });
            }
            changes.push((hash.to_vec(), encoded));
        }
        let top = begin(top, self.root, changes, &mut self.nodes)?;
        let mut root = self.root;
        for new in self.nodes.update_all(vec![top])? {
            root = new;
        }
        Ok((root, flat_changes))
    }

    fn update_tries(&mut self, draft: Option<(Draft, Hash)>) -> Result<Hash, TrieError> {
        let flat = self.flat_to_change();
        let mut lost = Vec::new();
        if let Some(flat) = &flat {
            self.lose_storages(flat, &mut lost)?;
        }
        self.lost.clear();
        let mut made = None;
        // A witness needs the nodes that were there before.
        if let Some((draft, root)) = draft.filter(|_| self.read.is_none()) {
            let (storages, top) = (draft.storages, draft.top);
            self.nodes.adopt(draft.nodes);
            made = self.make_tries(&storages, top.as_ref(), &flat).ok();
            made = made.filter(|(new, _)| *new == root);
        }
        let (root, changes) = match made {
            Some(made) => made,
            None => self.make_tries(&BTreeMap::new(), None, &flat)?,
        };
        let before = std::mem::replace(&mut self.root, root);
        self.last_commit = Some(Commit {
            before,
            after: root,
            accounts: self.accounts.keys().copied().collect(),
        });
        if flat.is_some() {
            lost.extend(changes);
            self.steps.push(Step {
                before,
                after: root,
                changes: lost,
            });
        }
        self.accounts.clear();
        self.stacks.truncate(KEPT_STACKS);
        self.kept_codes = self.codes.len();
        Ok(self.root)
    }

    // The flat state.

    /// Makes a flat state from what the last commit has, also in memory, and uses it.
    pub fn make_flat(&mut self, folder: &str, secret: [u8; 16]) -> Result<Arc<Flat>, String> {
        let filler = Filler::new(folder, &self.root, secret)?;
        filler.work_on(&self.nodes);
        let flat = Arc::clone(filler.flat());
        filler.finish()?;
        self.set_flat(Some(Arc::clone(&flat)));
        Ok(flat)
    }

    /// Takes a flat state, from which accounts and slots come if it has them, or stops to use
    /// one.
    pub fn set_flat(&mut self, flat: Option<Arc<Flat>>) {
        self.steps.clear();
        use_flat(&mut self.nodes, flat);
    }

    /// The flat state, if there is one that isn't off.
    pub fn flat(&self) -> Option<Arc<Flat>> {
        flat_of(&self.nodes)
    }

    /// The same, if it has to know what a commit changes.
    fn flat_to_change(&self) -> Option<Arc<Flat>> {
        if self.nodes.is_trial() {
            return None;
        }
        self.flat()
    }

    /// Tells the flat state that a block is about to build on the last commit.
    pub fn lead_flat(&mut self) {
        self.steps.clear();
        if let Some(flat) = self.flat() {
            flat.lead(&self.root);
        }
    }

    /// Tells the flat state of all commits since then. What they are of has to be valid.
    pub fn publish(&mut self) {
        let steps = std::mem::take(&mut self.steps);
        if let Some(flat) = self.flat() {
            for step in steps {
                flat.add(&step.before, &step.after, step.changes);
            }
        }
    }

    /// Adds the slots that accounts have lost with all of their storage.
    fn lose_storages(&self, flat: &Flat, changes: &mut Vec<FlatChange>) -> Result<(), TrieError> {
        for (address, root) in &self.lost {
            if let Some(Some(account)) = self.accounts.get(address) {
                // It has been undone.
                if account.storage_root == *root {
                    continue;
                }
            }
            lose_storage(flat, &self.nodes, address, root, changes)?;
        }
        Ok(())
    }

    /// Removes an account, with its storage.
    fn remove_account(&mut self, address: &Address) {
        if let Some(Some(account)) = self.accounts.insert(*address, None) {
            self.note_lost(address, account.storage_root);
        }
    }

    /// Notes that an account may have lost its storage, which has this root on the last commit.
    fn note_lost(&mut self, address: &Address, root: Hash) {
        if root != EMPTY_ROOT && root != PLANNED_ROOT {
            self.lost.entry(*address).or_insert(root);
        }
    }

    /// The same after a block that has gone by a plan, from the whole list of what it has
    /// changed. If `root` is there, then `join` has made the state already.
    pub fn commit_list(
        &mut self,
        list: &Accesses,
        plan: &Plan,
        root: Option<Hash>,
    ) -> Result<Hash, Unknown> {
        if let Some(problem) = self.problem {
            return Err(problem);
        }
        self.accounts.clear();
        self.stacks.truncate(KEPT_STACKS);
        self.plan = None;
        let Some(root) = root else {
            self.change_by(list, plan);
            return self.commit();
        };
        for touched in list.accounts.values() {
            if let Some((_, code)) = touched.codes.last() {
                self.add_code(code.clone());
            }
        }
        if self.flat_to_change().is_some() {
            self.steps.push(Step {
                before: self.root,
                after: root,
                changes: std::mem::take(&mut self.joined),
            });
        }
        self.last_commit = Some(Commit {
            before: self.root,
            after: root,
            accounts: list.accounts.keys().copied().collect(),
        });
        self.root = root;
        self.kept_codes = self.codes.len();
        Ok(self.root)
    }

    /// Puts together the state after a block that a team has made. Nobody goes to it before
    /// `commit_list` does. Returns nothing if something was wrong.
    pub fn join(&mut self, making: &Making, made: Vec<Option<Made>>) -> Option<Hash> {
        self.joined.clear();
        if let Some(flat) = self.flat_to_change() {
            self.joined = making.flat_changes(&flat, &mut self.nodes, &self.root)?;
        }
        making.join(&mut self.nodes, made)
    }

    pub fn root(&self) -> Hash {
        self.root
    }

    /// The last commit that has worked.
    pub fn last_commit(&self) -> Option<&Commit> {
        self.last_commit.as_ref()
    }

    /// Goes to the state with another root, and forgets what isn't committed.
    pub fn go_to(&mut self, root: Hash) {
        self.drop_transaction();
        self.accesses = None;
        self.plan = None;
        self.problem = None;
        self.accounts.clear();
        self.stacks.truncate(KEPT_STACKS);
        self.lost.clear();
        self.steps.clear();
        self.moved.clear();
        self.shows_ether = false;
        self.uses = None;
        self.read = None;
        while self.codes.len() > self.kept_codes {
            if let Some(code) = self.codes.pop() {
                self.places.remove(&code.code.hash);
            }
        }
        self.root = root;
    }

    /// After this, `end_trial` can forget all that gets committed.
    pub fn start_trial(&mut self) {
        self.nodes.start_trial();
        self.codes_before = Some(self.kept_codes);
    }

    /// Goes back to the state with this root, from before the trial.
    pub fn end_trial(&mut self, root: Hash) {
        self.nodes.end_trial();
        if let Some(count) = self.codes_before.take() {
            self.kept_codes = count;
        }
        self.go_to(root);
    }

    /// Starts to note what is read of the state. It has to be in a trial, and nothing may
    /// have been read yet since the last commit.
    pub fn start_witness(&mut self) {
        self.nodes.start_uses();
        self.read = Some(Reads::default());
    }

    /// What was read since then and was there before the trial.
    pub fn take_witness(&mut self) -> Result<Witness, TrieError> {
        let nodes = self.nodes.take_uses()?;
        let read = self.read.take().unwrap_or_default();
        let mut codes = Vec::new();
        for place in read.codes {
            if place != EMPTY_CODE {
                codes.push(self.codes[place].code.bytes.clone());
            }
        }
        Ok(Witness {
            nodes,
            codes,
            oldest: read.oldest,
            headers: Vec::new(),
        })
    }

    /// Notes that something asks for the hash of a block.
    pub fn use_block(&mut self, number: u64) {
        if let Some(read) = &mut self.read {
            if read.oldest.is_none() || read.oldest > Some(number) {
                read.oldest = Some(number);
            }
        }
    }

    // Changes that a call wants which isn't a transaction.

    /// Lets ether that moves leave a log before Amsterdam too.
    pub fn show_ether(&mut self) {
        self.shows_ether = true;
    }

    pub fn shows_ether(&self) -> bool {
        self.shows_ether
    }

    /// Starts to note which accounts and slots the instructions name.
    pub fn start_uses(&mut self) {
        self.uses = Some(Uses::default());
    }

    /// Drops what was noted so far, if anything is.
    pub fn restart_uses(&mut self) {
        if self.uses.is_some() {
            self.uses = Some(Uses::default());
        }
    }

    pub fn take_uses(&mut self) -> Uses {
        self.uses.take().unwrap_or_default()
    }

    /// Notes that an instruction names an account.
    pub fn use_address(&mut self, address: &Address) {
        if let Some(uses) = &mut self.uses {
            uses.addresses.insert(*address);
        }
    }

    /// Gives an account these slots and no others.
    pub fn set_storage(&mut self, address: &Address, slots: &[(U256, U256)]) {
        self.clear_storage(address);
        for (key, value) in slots {
            self.set_slot(address, *key, *value);
        }
    }

    /// Lets a precompiled contract run at an address, or none.
    pub fn move_precompile(&mut self, address: &Address, code: Option<Address>) {
        self.moved.insert(*address, code);
    }

    /// Puts them all back.
    pub fn restore_precompiles(&mut self) {
        self.moved.clear();
    }

    /// The precompiled contract that runs at an address, if one does.
    pub fn precompile_at(&self, fork: Fork, address: &Address) -> Option<Address> {
        if !self.moved.is_empty() {
            if let Some(moved) = self.moved.get(address) {
                return *moved;
            }
        }
        if is_precompile(fork, address) {
            Some(*address)
        } else {
            None
        }
    }

    /// How many nodes the tries have, over all roots.
    pub fn size(&self) -> usize {
        self.nodes.len()
    }

    /// Forgets all states but those with these roots, and those on disk. If somebody is
    /// between `start_keep` and `end_keep`, that one does it.
    pub fn keep(&mut self, roots: &[Hash]) -> Result<(), Unknown> {
        match self.start_keep(roots.to_vec(), Vec::new()) {
            Some(keeping) => {
                let reached = keeping.run();
                self.end_keep(reached).map(|_| ())
            }
            None => Ok(()),
        }
    }

    /// The same in two parts. Between them, somebody has to run what this returns, and others
    /// can use the state. `written` are nodes that a save has brought to the disk.
    pub fn start_keep(&mut self, roots: Vec<Hash>, written: Vec<Hash>) -> Option<Keeping> {
        if self.nodes.is_forgetting() {
            self.nodes.forget(&written);
            return None;
        }
        Some(Keeping {
            reach: self.nodes.start_forgetting(),
            roots,
            written,
        })
    }

    /// Ends what `start_keep` has begun. It takes long to drop what this returns, but that
    /// doesn't need the state.
    pub fn end_keep(&mut self, reached: Result<Reached, Unknown>) -> Result<Reached, Unknown> {
        match reached {
            Ok(mut reached) => {
                self.nodes.end_forgetting(Some(&mut reached));
                Ok(reached)
            }
            Err(problem) => {
                self.stop_keep();
                Err(problem)
            }
        }
    }

    /// Ends it without a result, so that all nodes stay.
    pub fn stop_keep(&mut self) {
        self.nodes.end_forgetting(None);
    }

    /// Whether somebody is between `start_keep` and `end_keep`.
    pub fn is_keeping(&self) -> bool {
        self.nodes.is_forgetting()
    }

    /// Takes a disk, from which and to which states can go.
    pub fn set_disk(&mut self, disk: Disk) {
        self.nodes.set_disk(disk);
    }

    /// Moves the state with this root to the disk, with a text that says what it is, and
    /// forgets what isn't committed.
    pub fn save(&mut self, root: &Hash, label: &[u8]) -> Result<(), String> {
        let saved = self.start_save(root)?.run(label);
        let written = self.end_save(saved)?;
        self.nodes.forget(&written);
        Ok(())
    }

    /// The same in two parts. Between them, somebody has to run what this returns, and others
    /// can use the state.
    pub fn start_save(&mut self, root: &Hash) -> Result<Saving, String> {
        self.go_to(self.root);
        let disk = match self.nodes.disk() {
            Some(disk) => disk.start_apart()?,
            None => return Err(String::from("there is no disk for the state")),
        };
        // All code goes there, also that of other states.
        let mut codes = Vec::new();
        for held in &self.codes {
            if !held.is_saved && !held.code.is_missing {
                codes.push(Arc::clone(&held.code));
            }
        }
        Ok(Saving {
            disk,
            nodes: self.nodes.clone(),
            root: *root,
            codes,
            flat: self.flat(),
        })
    }

    /// Ends what `start_save` has begun. The nodes that this returns are on the disk now, but
    /// also still in memory, until `start_keep` or `Nodes::forget` gets them.
    pub fn end_save(&mut self, saved: Result<Saved, String>) -> Result<Vec<Hash>, String> {
        if let (Ok(saved), Some(flat)) = (&saved, self.flat()) {
            flat.has_saved(&saved.root);
        }
        let (disk, saved) = match saved {
            Ok(saved) => (Some(saved.disk), Ok((saved.written, saved.codes))),
            Err(problem) => (None, Err(problem)),
        };
        if let Some(old) = self.nodes.disk() {
            old.end_apart(disk);
        }
        let (written, codes) = saved?;
        for hash in &codes {
            if let Some(place) = self.places.get(hash) {
                self.codes[*place].is_saved = true;
            }
        }
        self.trim_codes();
        Ok(written)
    }

    /// How many bytes codes may take in memory from now on, instead of 256 MiB.
    pub fn limit_codes(&mut self, bytes: usize) {
        self.most_code = bytes;
    }

    /// The same as `trim_codes`, if much code has come since the last time. This is for after each
    /// block, since one can ask for hundreds of megabytes.
    pub fn trim_new_codes(&mut self) {
        if self.new_code >= self.most_code / 8 {
            self.trim_codes();
        }
    }

    /// Forgets some codes if all of them take too much memory, first those that weren't used
    /// lately. Those that aren't on disk stay. If some go, so does all that isn't committed.
    fn trim_codes(&mut self) {
        self.new_code = 0;
        let mut size = 0;
        for held in &self.codes {
            size += held.code.size();
        }
        // During a trial, and in a state that keeps all codes, others count on their places.
        if size <= self.most_code || self.codes_before.is_some() || self.kept_codes == usize::MAX {
            return;
        }
        self.go_to(self.root);
        let mut others = self.codes.split_off(1);
        for held in &mut others {
            held.uses /= 2;
            if held.code.was_used.swap(false, Ordering::Relaxed) {
                held.uses += USE;
            }
        }
        // Of those with as many uses, the oldest come first.
        others.sort_by_key(|held| (held.is_saved, u32::MAX - held.uses));
        let mut shelf = Shelf::new();
        self.places.clear();
        self.places.insert(EMPTY_CODE_HASH, EMPTY_CODE);
        let mut left = self.most_code / 2;
        for held in others {
            let size = held.code.size();
            // Nobody has asked for the bytes of a missing one, or it is what `drop_code` has left.
            if held.code.is_missing || held.is_saved && size > left {
                continue;
            }
            left = left.saturating_sub(size);
            let hash = held.code.hash;
            self.places.insert(hash, self.codes.len());
            shelf.insert(hash, Arc::clone(&held.code));
            self.codes.push(held);
        }
        self.shelf = Arc::new(shelf);
        self.off_shelf.clear();
        self.kept_codes = self.codes.len();
    }

    /// The nodes of all tries.
    pub fn nodes(&mut self) -> &mut Nodes {
        &mut self.nodes
    }

    /// Whether the files on disk have become much larger than one state.
    pub fn is_large(&self, spare: u64) -> bool {
        self.nodes.is_large(spare)
    }

    /// How many bytes the tries on disk take.
    pub fn disk_bytes(&self) -> u64 {
        self.nodes.disk_bytes()
    }

    /// Puts a copy of the disk in its place, and returns the old one.
    pub(crate) fn replace_disk(&mut self, copy: Disk, moved: &mut Moved) -> Result<Disk, String> {
        let mut disk = match self.nodes.take_disk() {
            Some(disk) => disk,
            None => return Err(String::from("there is no disk for the state")),
        };
        let result = disk.replace(copy);
        self.nodes.set_disk(disk);
        if result.is_ok() {
            self.nodes.forget_places(moved);
            // The copy may lack some that no state needs now. One can need it again.
            for held in &mut self.codes {
                held.is_saved = false;
            }
        }
        result
    }

    // Code.

    /// The code with this hash, if it is known. The nodes of tries don't count.
    pub fn find_code(&self, hash: &Hash) -> Option<Vec<u8>> {
        if let Some(code) = self.held_code(hash) {
            return Some(code.bytes.clone());
        }
        match self.nodes.read(hash) {
            Ok(bytes) if !trie::is_node(&bytes) => Some(bytes),
            _ => self.nodes.read_code_at(&other_name(hash), hash).ok(),
        }
    }

    /// An empty stack for a new frame.
    pub(crate) fn take_stack(&mut self) -> Stack {
        self.stacks.pop().unwrap_or_else(Stack::new)
    }

    /// Takes back the stack of a frame that has ended.
    pub(crate) fn keep_stack(&mut self, mut stack: Stack) {
        if self.stacks.len() < MOST_STACKS {
            stack.size = 0;
            self.stacks.push(stack);
        }
    }

    pub fn code(&self, place: usize) -> &Code {
        &self.codes[place].code
    }

    /// The same, to keep while the state changes.
    pub(crate) fn shared_code(&self, place: usize) -> Arc<Code> {
        Arc::clone(&self.codes[place].code)
    }

    /// The code with this hash, if it is in memory.
    pub fn held_code(&self, hash: &Hash) -> Option<Arc<Code>> {
        let held = &self.codes[*self.places.get(hash)?];
        if held.code.is_missing {
            None
        } else {
            Some(Arc::clone(&held.code))
        }
    }

    /// Stores some code, and returns its place.
    pub fn add_code(&mut self, bytes: Vec<u8>) -> usize {
        let hash = keccak256(&bytes);
        let place = self.place_of(hash);
        if self.codes[place].code.is_missing {
            self.fill(place, Held::new(Code::new(bytes, hash)));
        }
        place
    }

    /// Puts a code in the place of a missing one.
    fn fill(&mut self, place: usize, held: Held) {
        self.new_code += held.code.size();
        held.code.note_use();
        self.codes[place] = held;
        self.off_shelf.push(place);
    }

    /// All codes in memory, for states on other threads. There can be thousands, so it only
    /// adds the new ones.
    pub(crate) fn shelve(&mut self) -> Arc<Shelf> {
        // The plan of an earlier block has the shelf too.
        self.ahead = None;
        if !self.off_shelf.is_empty() {
            let shelf = Arc::make_mut(&mut self.shelf);
            for place in std::mem::take(&mut self.off_shelf) {
                // Something else can be there by now, also what `hold_code` has stored.
                if let Some(held) = self.codes.get(place) {
                    let hash = held.code.hash;
                    if !held.code.is_missing && hash != [0; 32] {
                        shelf.insert(hash, Arc::clone(&held.code));
                    }
                }
            }
        }
        Arc::clone(&self.shelf)
    }

    /// The codes that this state has got since the last time and the one that it is a copy of
    /// lacks. That one can take them with `keep_codes`.
    pub fn take_new_codes(&mut self) -> Vec<Arc<Code>> {
        let mut out = Vec::new();
        for place in std::mem::take(&mut self.off_shelf) {
            if let Some(held) = self.codes.get(place) {
                let hash = held.code.hash;
                if held.is_saved && !held.code.is_missing && !self.shelf.contains_key(&hash) {
                    out.push(Arc::clone(&held.code));
                }
            }
        }
        out
    }

    /// Stores what creates a contract, until `drop_code`. Nobody can look it up, so it
    /// needs no hash.
    pub fn hold_code(&mut self, bytes: Vec<u8>) -> usize {
        self.codes.push(Held::new(Code::new(bytes, [0; 32])));
        self.codes.len() - 1
    }

    /// Forgets what `hold_code` has stored. All others keep their places.
    pub fn drop_code(&mut self, place: usize) {
        if place + 1 == self.codes.len() {
            self.codes.pop();
        } else {
            self.codes[place] = Held::new(Code::missing([0; 32]));
        }
    }

    /// The place of the code with this hash, which may not be known yet.
    fn place_of(&mut self, hash: Hash) -> usize {
        if let Some(place) = self.places.get(&hash) {
            return *place;
        }
        let place = self.codes.len();
        self.codes.push(Held::new(Code::missing(hash)));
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
        let balance = self.funds(address);
        if let Some(starts) = &mut self.starts {
            starts.see_balance(address);
        }
        balance
    }

    /// The same for a payment, which doesn't depend on all of it.
    fn funds(&mut self, address: &Address) -> U256 {
        match self.find(address) {
            Some(account) => account.balance,
            None => u256::ZERO,
        }
    }

    /// What a payment would leave, if there is enough for it.
    fn after_paying(&mut self, address: &Address, amount: &U256) -> Option<U256> {
        let left = self.funds(address).checked_sub(amount);
        if let Some(starts) = &mut self.starts {
            starts.see_payment(address, left);
        }
        left
    }

    /// Whether the account has so much.
    pub fn can_pay(&mut self, address: &Address, amount: &U256) -> bool {
        amount.is_zero() || self.after_paying(address, amount).is_some()
    }

    pub fn nonce(&mut self, address: &Address) -> u64 {
        let nonce = match self.find(address) {
            Some(account) => account.nonce,
            None => 0,
        };
        if let Some(starts) = &mut self.starts {
            starts.see_nonce(address);
        }
        nonce
    }

    /// The hash of the account's code.
    pub fn code_hash(&mut self, address: &Address) -> Hash {
        match self.find(address) {
            Some(account) => {
                let place = account.code;
                self.codes[place].code.hash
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
        if self.codes[place].code.is_missing {
            self.load_code(place);
        }
        self.codes[place].code.note_use();
        if let Some(read) = &mut self.read {
            if read.written.get(&place).copied().unwrap_or(0) == 0 {
                read.codes.insert(place);
            }
        }
        place
    }

    /// Finds the bytes of a code that isn't in memory.
    fn load_code(&mut self, place: usize) {
        let hash = self.codes[place].code.hash;
        if let Some(code) = self.shelf.get(&hash) {
            // It may not be on the disk yet.
            let code = Arc::clone(code);
            self.fill(
                place,
                Held {
                    code,
                    is_saved: false,
                    uses: 0,
                },
            );
            return;
        }
        let code = match &self.plan {
            Some(plan) => plan.load_code(&hash, &self.nodes),
            None => match self.slots.as_ref().and_then(|slots| slots.code(&hash)) {
                Some(code) => Ok(code),
                None => read_code(&self.nodes, &hash).map(|bytes| {
                    let code = Arc::new(Code::new(bytes, hash));
                    if let Some(slots) = &self.slots {
                        slots.add_code(&code);
                    }
                    code
                }),
            },
        };
        match code {
            Ok(code) => self.fill(
                place,
                Held {
                    code,
                    is_saved: true,
                    uses: 0,
                },
            ),
            Err(problem) => self.note(Unknown::Trie(problem)),
        }
    }

    /// The same for somebody who only watches, so that the block doesn't see it.
    pub fn watch_code(&mut self, address: &Address) -> usize {
        let accesses = self.accesses.take();
        let place = self.code_of(address);
        self.accesses = accesses;
        place
    }

    pub fn slot(&mut self, address: &Address, key: &U256) -> U256 {
        if let Some(accesses) = &mut self.accesses {
            accesses.see_slot(address, key);
        }
        let root = match self.find(address) {
            Some(account) => match account.storage.get(key) {
                Some(value) => return *value,
                None => account.storage_root,
            },
            None => return u256::ZERO,
        };
        let guess = match &self.starts {
            Some(starts) => starts.guess(address, key),
            None => None,
        };
        let value = match guess {
            Some(value) => value,
            None => match self.read_slot(address, &root, key) {
                Ok(value) => value,
                Err(problem) => {
                    self.note(Unknown::Trie(problem));
                    u256::ZERO
                }
            },
        };
        if let Some(starts) = &mut self.starts {
            let (key, is_guess) = (*key, guess.is_some());
            starts.add_slot(
                address,
                Found {
                    key,
                    value,
                    is_guess,
                },
            );
        }
        self.existing(address).storage.insert(*key, value);
        value
    }

    /// The root of the account's storage as of the last commit, and the nodes
    /// that prove what the state says about the account.
    pub fn prove_account(&mut self, address: &Address) -> Result<(Hash, Vec<Vec<u8>>), TrieError> {
        let root = match self.read_account(address)? {
            Some(account) => account.storage_root,
            None => EMPTY_ROOT,
        };
        Ok((root, self.nodes.proof(&self.root, &keccak256(address))?))
    }

    /// The nodes that prove what a slot holds in the storage with this root.
    pub fn prove_slot(&mut self, root: &Hash, key: &U256) -> Result<Vec<Vec<u8>>, TrieError> {
        self.nodes.proof(root, &keccak256(&key.to_be_bytes()))
    }

    /// What the slot held when the transaction began.
    pub fn original_slot(&mut self, address: &Address, key: &U256) -> U256 {
        match self.originals.get(&(*address, *key)) {
            Some(value) => *value,
            None => self.slot(address, key),
        }
    }

    /// Whether a contract could be created here. Since Amsterdam only the nonce
    /// and the code count.
    pub fn is_free(&mut self, fork: Fork, address: &Address) -> bool {
        if fork < Fork::Amsterdam {
            return self.is_vacant(address);
        }
        match self.find(address) {
            Some(account) => account.nonce == 0 && account.code == EMPTY_CODE,
            None => true,
        }
    }

    fn is_vacant(&mut self, address: &Address) -> bool {
        self.exists(address);
        if let Some(starts) = &mut self.starts {
            starts.see_nonce(address);
            starts.see_all_slots(address);
        }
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
            self.note_way(address, None);
        }
        if self.ways.is_some() && !self.existing(address).is_changed {
            self.note_way(address, None);
        }
        let account = self.existing(address);
        account.is_changed = true;
        account
    }

    /// Adds the account if there is none. Since EIP-161 the transaction's end
    /// removes it if it is empty, also if it was there before.
    pub fn touch(&mut self, address: &Address) {
        let balance = self.balance(address);
        self.set_balance(address, balance);
        if *address == RIPEMD160 {
            self.touched_ripemd = true;
        }
    }

    /// Once the whole transaction has failed, it has touched nothing.
    pub fn forget_touch(&mut self) {
        self.touched_ripemd = false;
    }

    pub fn set_balance(&mut self, address: &Address, balance: U256) {
        self.put_balance(address, balance);
        if let Some(starts) = &mut self.starts {
            starts.see_balance(address);
        }
    }

    fn put_balance(&mut self, address: &Address, balance: U256) {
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
        let balance = self.funds(address).wrapping_add(amount);
        self.put_balance(address, balance);
    }

    /// Takes `amount` away. Only for somebody's question there may be too little.
    pub fn pay(&mut self, address: &Address, amount: &U256) {
        self.after_paying(address, amount);
        let left = self.funds(address).wrapping_sub(amount);
        self.put_balance(address, left);
    }

    /// Moves `amount`, if there is enough.
    pub fn transfer(&mut self, from: &Address, to: &Address, amount: &U256) -> bool {
        if amount.is_zero() {
            return true;
        }
        match self.after_paying(from, amount) {
            Some(rest) => {
                self.put_balance(from, rest);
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
        if let Some(starts) = &mut self.starts {
            starts.see_nonce(address);
        }
    }

    pub fn set_code(&mut self, address: &Address, bytes: Vec<u8>) {
        let place = self.add_code(bytes);
        let account = self.account_mut(address);
        let old = account.code;
        account.code = place;
        self.journal.push(Change::Code(*address, old));
        if let Some(read) = &mut self.read {
            *read.written.entry(place).or_insert(0) += 1;
        }
    }

    pub fn set_slot(&mut self, address: &Address, key: U256, value: U256) {
        let old = self.slot(address, &key);
        if !self.originals.contains_key(&(*address, key)) {
            self.originals.insert((*address, key), old);
        }
        // A zero can still be another value than before the transaction.
        if old == value && !self.cleared.contains(address) {
            return;
        }
        let account = self.account_mut(address);
        account.storage.insert(key, value);
        if account.written.insert(key) && account.storage_root != EMPTY_ROOT {
            self.note_way(address, Some(key));
        }
        self.journal.push(Change::Slot(*address, key, old));
    }

    /// Removes all of an account's slots.
    pub fn clear_storage(&mut self, address: &Address) {
        let account = match self.find(address) {
            Some(account) => account,
            None => return,
        };
        if account.storage.is_empty() && account.storage_root == EMPTY_ROOT {
            return;
        }
        let old = std::mem::take(&mut account.storage);
        let old_root = account.storage_root;
        account.storage_root = EMPTY_ROOT;
        account.is_changed = true;
        self.note_lost(address, old_root);
        if let Some(starts) = &mut self.starts {
            starts.is_lost = true;
        }
        self.journal.push(Change::Storage(*address, old, old_root));
        self.cleared.insert(*address);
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

    /// What VOUCH has last stored for the account under this key.
    pub fn vouch(&self, address: &Address, key: &U256) -> U256 {
        match self.vouches.get(&(*address, *key)) {
            Some(value) => *value,
            None => u256::ZERO,
        }
    }

    pub fn set_vouch(&mut self, address: &Address, key: U256, value: U256) {
        let old = self.vouch(address, &key);
        self.vouches.insert((*address, key), value);
        self.journal.push(Change::Vouch(*address, key, old));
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
        if let Some(uses) = &mut self.uses {
            uses.slots.insert((*address, *key));
        }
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

    pub fn is_destroyed(&self, address: &Address) -> bool {
        self.destroyed.contains(address)
    }

    // EIP-7851: the delegations that wait for the end of the call.

    pub fn next_delegation(&self, address: &Address) -> Option<Address> {
        self.delegations.get(address).copied()
    }

    pub fn set_next_delegation(&mut self, address: &Address, target: &Address) {
        let old = self.delegations.insert(*address, *target);
        self.journal.push(Change::Delegation(*address, old));
    }

    /// The same, but the account delegates to nothing new after all.
    pub fn take_next_delegation(&mut self, address: &Address) -> Option<Address> {
        let old = self.delegations.remove(address);
        self.journal.push(Change::Delegation(*address, old));
        old
    }

    /// Sets the code of the accounts that have asked for it.
    pub fn commit_delegations(&mut self) {
        let mut waiting = Vec::new();
        for (address, target) in &self.delegations {
            waiting.push((*address, *target));
        }
        for (address, target) in waiting {
            self.set_code(&address, crate::calls::keyless_delegation_to(&target));
        }
        self.delegations.clear();
    }

    // EIP-8141: the frames of a transaction.

    /// Gets ready for a transaction with this many frames.
    pub fn start_frames(&mut self, count: usize) {
        self.state_gas = vec![0; count];
    }

    pub fn approval(&self) -> Approval {
        self.approval
    }

    pub fn set_approval(&mut self, approval: Approval) {
        self.journal.push(Change::Approval(self.approval));
        self.approval = approval;
    }

    /// The state gas that the frame under way has left.
    pub fn pool(&self) -> u64 {
        self.pool
    }

    pub fn set_pool(&mut self, gas: u64) {
        self.journal.push(Change::Pool(self.pool));
        self.pool = gas;
    }

    pub fn charge_pool(&mut self, amount: u64) -> Result<(), Halt> {
        if self.pool < amount {
            return Err(Halt);
        }
        self.set_pool(self.pool - amount);
        Ok(())
    }

    /// The state gas that a frame which has ended has used.
    pub fn state_gas(&self, frame: usize) -> u64 {
        self.state_gas[frame]
    }

    pub fn set_state_gas(&mut self, frame: usize, gas: u64) {
        self.journal
            .push(Change::StateGas(frame, self.state_gas[frame]));
        self.state_gas[frame] = gas;
    }

    /// Remembers which frame has paid for a new slot, or that none has.
    pub fn set_slot_payer(&mut self, address: &Address, key: &U256, frame: Option<usize>) {
        let slot = (*address, *key);
        let old = match frame {
            Some(frame) => self.slot_payers.insert(slot, frame),
            None => self.slot_payers.remove(&slot),
        };
        self.journal.push(Change::SlotPayer(*address, *key, old));
    }

    pub fn slot_payer(&self, address: &Address, key: &U256) -> Option<usize> {
        self.slot_payers.get(&(*address, *key)).copied()
    }

    /// Drops the transient storage, as between two frames.
    pub fn clear_transient(&mut self) {
        self.transient.clear();
    }

    pub fn add_refund(&mut self, amount: i64) {
        self.refund += amount;
    }

    pub fn refund(&self) -> i64 {
        self.refund
    }

    pub fn add_log(&mut self, log: Log) {
        if let Some(trace) = &mut self.trace {
            trace.add_log(&log, self.logs.len());
        }
        self.logs.push(log);
    }

    /// Takes the logs so far. Nothing from before can be undone after this.
    pub fn take_logs(&mut self) -> Vec<Log> {
        if let Some(trace) = &mut self.trace {
            trace.skip_logs(self.logs.len());
        }
        std::mem::take(&mut self.logs)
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
            Change::Code(address, old) => {
                let new = std::mem::replace(&mut self.existing(&address).code, old);
                if let Some(read) = &mut self.read {
                    if let Some(count) = read.written.get_mut(&new) {
                        *count -= 1;
                    }
                }
            }
            Change::Slot(address, key, old) => {
                self.existing(&address).storage.insert(key, old);
            }
            Change::Transient(address, key, old) => {
                self.transient.insert((address, key), old);
            }
            Change::Vouch(address, key, old) => {
                self.vouches.insert((address, key), old);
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
            Change::Storage(address, slots, root) => {
                let account = self.existing(&address);
                account.storage = slots;
                account.storage_root = root;
            }
            Change::Delegation(address, old) => match old {
                Some(target) => {
                    self.delegations.insert(address, target);
                }
                None => {
                    self.delegations.remove(&address);
                }
            },
            Change::Approval(old) => self.approval = old,
            Change::Pool(old) => self.pool = old,
            Change::StateGas(frame, old) => self.state_gas[frame] = old,
            Change::SlotPayer(address, key, old) => match old {
                Some(frame) => {
                    self.slot_payers.insert((address, key), frame);
                }
                None => {
                    self.slot_payers.remove(&(address, key));
                }
            },
        }
    }

    /// An account that was found or added before.
    fn existing(&mut self, address: &Address) -> &mut Account {
        self.accounts.get_mut(address).unwrap().as_mut().unwrap()
    }

    /// Ends the transaction, and returns its logs.
    pub fn finish_transaction(&mut self, fork: Fork) -> Vec<Log> {
        self.wrote.clear();
        if self.notes_writes {
            for change in &self.journal {
                if let Change::Slot(address, key, _) = change {
                    self.wrote.insert((*address, *key));
                }
            }
        }
        let mut trace = self.trace.take();
        if let Some(trace) = &mut trace {
            trace.accounts.before = self.traced_accounts(trace, true);
            trace.accounts.destroyed = self.destroyed.clone();
        }
        let logs = self.clean_up(fork);
        if let Some(trace) = &mut trace {
            trace.accounts.after = self.traced_accounts(trace, false);
        }
        self.trace = trace;
        logs
    }

    /// The accounts that a trace asks for, as they were before the transaction or as
    /// they are.
    fn traced_accounts(
        &mut self,
        trace: &mut Trace,
        is_before: bool,
    ) -> BTreeMap<Address, TracedAccount> {
        let mut out = BTreeMap::new();
        let mut codes = BTreeMap::new();
        // This isn't something that the block does.
        let accesses = self.accesses.take();
        for (address, keys) in trace.touched() {
            let mut account = TracedAccount {
                balance: self.balance(address),
                nonce: self.nonce(address),
                ..TracedAccount::default()
            };
            for key in keys {
                account.slots.insert(*key, self.slot(address, key));
            }
            codes.insert(*address, self.code_of(address));
            out.insert(*address, account);
        }
        self.accesses = accesses;
        if is_before {
            self.look_back(&mut out, &mut codes);
        }
        for (address, account) in &mut out {
            let code = match codes.get(address) {
                Some(place) => &self.codes[*place].code.bytes,
                None => continue,
            };
            if trace.takes(code.len()) {
                account.code = code.clone();
            }
        }
        out
    }

    /// Takes accounts back to what they were before the transaction, with the
    /// places of their codes.
    fn look_back(
        &self,
        accounts: &mut BTreeMap<Address, TracedAccount>,
        codes: &mut BTreeMap<Address, usize>,
    ) {
        for change in self.journal.iter().rev() {
            match change {
                Change::Balance(address, old) => {
                    if let Some(account) = accounts.get_mut(address) {
                        account.balance = *old;
                    }
                }
                Change::Nonce(address, old) => {
                    if let Some(account) = accounts.get_mut(address) {
                        account.nonce = *old;
                    }
                }
                Change::Code(address, old) => {
                    if let Some(code) = codes.get_mut(address) {
                        *code = *old;
                    }
                }
                Change::Slot(address, key, old) => {
                    if let Some(account) = accounts.get_mut(address) {
                        if let Some(value) = account.slots.get_mut(key) {
                            *value = *old;
                        }
                    }
                }
                _ => {}
            }
        }
    }

    /// Removes the accounts that the transaction destroyed and, since EIP-161,
    /// those that it left empty. Since Amsterdam a destroyed account keeps its
    /// balance.
    fn clean_up(&mut self, fork: Fork) -> Vec<Log> {
        for address in std::mem::take(&mut self.destroyed) {
            if fork < Fork::Amsterdam {
                self.remove_account(&address);
            } else {
                self.set_nonce(&address, 0);
                self.set_code(&address, Vec::new());
                self.clear_storage(&address);
            }
        }
        self.note_changes();
        if fork < Fork::Spurious {
            self.clear_transaction();
            return std::mem::take(&mut self.logs);
        }
        if self.touched_ripemd && self.exists(&RIPEMD160) && !self.is_alive(&RIPEMD160) {
            self.remove_account(&RIPEMD160);
        }
        for i in 0..self.journal.len() {
            let address = match &self.journal[i] {
                Change::Account(address) => *address,
                Change::Balance(address, _) => *address,
                Change::Nonce(address, _) => *address,
                Change::Code(address, _) => *address,
                _ => continue,
            };
            let is_empty = match self.accounts.get(&address) {
                Some(Some(account)) => account.is_empty(),
                _ => false,
            };
            if is_empty {
                self.remove_account(&address);
            }
        }
        self.clear_transaction();
        std::mem::take(&mut self.logs)
    }

    /// Undoes everything since the last transaction ended, as if the one under
    /// way had never been there.
    pub fn drop_transaction(&mut self) {
        self.revert(&Snapshot {
            changes: 0,
            logs: 0,
            refund: 0,
        });
        self.clear_transaction();
        if let Some(accesses) = &mut self.accesses {
            accesses.forget();
        }
    }

    fn clear_transaction(&mut self) {
        self.journal.clear();
        self.refund = 0;
        self.originals.clear();
        self.transient.clear();
        self.warm_addresses.clear();
        self.warm_slots.clear();
        self.created.clear();
        self.destroyed.clear();
        self.cleared.clear();
        self.touched_ripemd = false;
        self.delegations.clear();
        self.vouches.clear();
        self.approval = Approval::default();
        self.pool = 0;
        self.state_gas.clear();
        self.slot_payers.clear();
    }

    // The list of what a block does, from EIP-7928.

    /// Starts to remember what happens.
    pub fn start_accesses(&mut self) {
        self.accesses = Some(Accesses::default());
    }

    /// Remembers what the transaction has changed, from its journal. The first
    /// change of a value tells what it was before.
    fn note_changes(&mut self) {
        let mut accesses = match self.accesses.take() {
            Some(accesses) => accesses,
            None => return,
        };
        accesses.collect();
        // Those that lost their storage, with the slots that were known then, and its root.
        let mut lost: BTreeMap<Address, (&BTreeMap<U256, U256>, Hash)> = BTreeMap::new();
        let mut unknown = Vec::new();
        for change in &self.journal {
            match change {
                Change::Balance(address, old) => {
                    let before = accesses.before.entry(*address).or_default();
                    if before.balance.is_none() {
                        before.balance = Some(*old);
                    }
                }
                Change::Nonce(address, old) => {
                    let before = accesses.before.entry(*address).or_default();
                    if before.nonce.is_none() {
                        before.nonce = Some(*old);
                    }
                }
                Change::Code(address, old) => {
                    let before = accesses.before.entry(*address).or_default();
                    if before.code.is_none() {
                        before.code = Some(*old);
                    }
                }
                Change::Slot(address, key, old) => {
                    let slot = (*address, *key);
                    if accesses.slots_before.contains_key(&slot) {
                        continue;
                    }
                    let mut before = *old;
                    // It was zero only because the account has just been created. A few old
                    // accounts have slots without a nonce or a code.
                    if let Some((slots, root)) = lost.get(address) {
                        match slots.get(key) {
                            Some(value) => before = *value,
                            None => unknown.push((slot, *root)),
                        }
                    }
                    accesses.slots_before.insert(slot, before);
                }
                Change::Storage(address, slots, root) => {
                    // What the account has written until then counts as read.
                    let all = (*address, u256::ZERO)..=(*address, u256::MAX);
                    let mut gone = Vec::new();
                    for (slot, _) in accesses.slots_before.range(all) {
                        gone.push(*slot);
                    }
                    for slot in gone {
                        accesses.slots_before.remove(&slot);
                    }
                    if !lost.contains_key(address) {
                        lost.insert(*address, (slots, *root));
                    }
                }
                _ => {}
            }
        }
        for (slot, root) in unknown {
            // It may have gone again with the rest of the account.
            if let Some(before) = accesses.slots_before.get_mut(&slot) {
                match self.read_slot(&slot.0, &root, &slot.1) {
                    Ok(value) => *before = value,
                    Err(problem) => self.note(Unknown::Trie(problem)),
                }
            }
        }
        self.accesses = Some(accesses);
    }

    /// Ends a part of the block: adds the values that it has changed to the
    /// list.
    pub fn end_part(&mut self) {
        // While this is away, nothing that happens gets into the list.
        let mut accesses = match self.accesses.take() {
            Some(accesses) => accesses,
            None => return,
        };
        let part = accesses.part;
        for (address, before) in std::mem::take(&mut accesses.before) {
            let touched = accesses.accounts.entry(address).or_default();
            let balance = self.balance(&address);
            if before.balance.is_some() && before.balance != Some(balance) {
                touched.balances.push((part, balance));
            }
            let nonce = self.nonce(&address);
            if before.nonce.is_some() && before.nonce != Some(nonce) {
                touched.nonces.push((part, nonce));
            }
            if before.code.is_some() {
                let code = self.code_of(&address);
                if before.code != Some(code) {
                    let bytes = self.codes[code].code.bytes.clone();
                    touched.codes.push((part, bytes));
                }
            }
        }
        for ((address, key), before) in std::mem::take(&mut accesses.slots_before) {
            let value = self.slot(&address, &key);
            if value != before {
                let touched = accesses.accounts.entry(address).or_default();
                touched.slots.entry(key).or_default().push((part, value));
            }
        }
        accesses.part += 1;
        self.accesses = Some(accesses);
    }

    // Running the parts of a block at the same time.

    /// Whether the next block can go by a plan.
    pub fn takes_plan(&self) -> bool {
        self.trace.is_none() && self.read.is_none() && self.uses.is_none()
    }

    /// Whether reading the state can take long.
    pub fn has_disk(&self) -> bool {
        self.nodes.has_disk()
    }

    /// The same state for another thread, if nothing has changed since the last commit.
    pub fn share(&mut self) -> Result<State, String> {
        let mut state = State::new();
        state.nodes = self.nodes.share()?;
        state.root = self.root;
        state.shelf = self.shelve();
        Ok(state)
    }

    /// What threads that run some parts of a block by a plan make their states from. It is the
    /// state as of the last commit, whatever has changed since.
    pub fn lead(&self, plan: &Arc<Plan>) -> Result<Lead, String> {
        Ok(Lead {
            nodes: self.nodes.share()?,
            root: self.root,
            plan: Arc::clone(plan),
        })
    }

    /// Reads what a piece of the plan needs, for all that follow it.
    pub fn read_ahead(&mut self, piece: usize) -> Result<(), TrieError> {
        match &self.plan {
            Some(plan) => plan.read(piece, &mut self.nodes, &self.root),
            None => Ok(()),
        }
    }

    // Running transactions ahead of their block.

    /// Goes to the start of a transaction that runs ahead, on the state as of the last commit.
    /// Its sender's nonce is taken as the transaction says, since others may come first.
    pub fn start_ahead(
        &mut self,
        sender: &Address,
        nonce: u64,
        guesses: Option<(Arc<Guesses>, usize)>,
    ) {
        self.drop_transaction();
        self.accounts.clear();
        self.problem = None;
        self.starts = Some(Starts::new(guesses));
        if let Some(account) = self.find(sender) {
            account.nonce = nonce;
        }
        if let Some(starts) = &mut self.starts {
            starts.move_nonce(sender, nonce);
        }
    }

    /// Lets the sender have as much as its transaction needs. Somebody else in the block may give
    /// it that first, and only then can the block take what this leaves.
    pub fn fund(&mut self, sender: &Address, nonce: u64, needs: &U256) {
        let (mut account, code) = match self.find(sender) {
            Some(account) if account.balance >= *needs => return,
            Some(account) => (account.clone(), account.code),
            None if needs.is_zero() => return,
            None => (Account::new(), EMPTY_CODE),
        };
        account.nonce = nonce;
        account.balance = *needs;
        let encoded = account.encoded(self.codes[code].code.hash);
        self.accounts.insert(*sender, Some(account));
        if let Some(starts) = &mut self.starts {
            starts.fund(sender, encoded);
        }
    }

    /// What the transaction that has just ended leaves, if a block could take that.
    pub fn end_ahead(&mut self) -> Option<Left> {
        let starts = self.starts.take()?;
        if let (Some(brake), Some(known)) = (&mut self.brake, &self.known) {
            brake.check_proofs(known);
        }
        let has_stopped = match &self.brake {
            Some(brake) => !brake.has_let_it_end(),
            None => false,
        };
        if self.problem.is_some() || has_stopped || starts.is_lost {
            return None;
        }
        let mut accounts = Vec::with_capacity(self.accounts.len());
        for (address, found) in std::mem::take(&mut self.accounts) {
            let found = found.map(|account| {
                let held = self.codes[account.code].clone();
                (account, held)
            });
            accounts.push((address, found));
        }
        Some(Left { starts, accounts })
    }

    /// Shows what the last transaction has written to those that run ahead, instead of what it did
    /// when it ran ahead itself. Says whether that is something else. `notes_writes` has to be set.
    pub fn correct(&self, left: Option<&Left>, guesses: &Guesses, index: usize) -> bool {
        let old = left.map(Left::writes).unwrap_or_default();
        let mut new = Vec::with_capacity(self.wrote.len());
        for (address, key) in &self.wrote {
            let account = self.accounts.get(address).and_then(Option::as_ref);
            let value = account.and_then(|account| account.storage.get(key));
            new.push((*address, *key, value.copied().unwrap_or(u256::ZERO)));
        }
        guesses.replace(index, &old, &new)
    }

    /// Whether the transaction would do the same now.
    pub fn could_take(&self, left: &Left) -> bool {
        for (address, start) in &left.starts.accounts {
            let now = match self.accounts.get(address) {
                Some(now) => now,
                // Nothing has looked at it since the last commit.
                None if start.is_later || start.slots.iter().any(|slot| slot.is_guess) => {
                    return false;
                }
                None => continue,
            };
            let (now, before) = match (now, &start.account) {
                // A new contract has nothing in its slots, whatever an earlier transaction may
                // have left there.
                (None, None) if start.slots.iter().all(|slot| slot.value.is_zero()) => continue,
                (Some(now), Some(before)) => (now, before),
                _ => return false,
            };
            let code = &self.codes[now.code].code.hash;
            if before.code_hash != *code
                || before.storage_root != now.storage_root
                || !start.takes_nonce(before, now.nonce)
                || !start.takes_balance(before, &now.balance)
                || (start.is_bare && !now.storage.is_empty())
            {
                return false;
            }
            for slot in &start.slots {
                match now.storage.get(&slot.key) {
                    Some(now) if *now == slot.value => {}
                    None if !slot.is_guess => {}
                    _ => return false,
                }
            }
        }
        true
    }

    /// Takes what a transaction leaves as if it had run here. `could_take` has to be true.
    pub fn take_left(&mut self, left: Left) {
        for (address, found) in left.accounts {
            let start = left.starts.accounts.get(&address);
            let before = start.and_then(|start| start.account.as_ref());
            let mut new = match found {
                Some((mut account, held)) => {
                    account.code = self.keep_held(held);
                    account
                }
                None => {
                    self.remove_account(&address);
                    if let Some(before) = before {
                        self.note_lost(&address, before.storage_root);
                    }
                    continue;
                }
            };
            if let (Some(Some(now)), Some(before)) = (self.accounts.get_mut(&address), before) {
                // The balance may be another one than it has started with.
                let balance = now.balance.wrapping_add(&new.balance);
                now.balance = balance.wrapping_sub(&before.balance);
                if start.is_some_and(|start| start.has_nonce) {
                    now.nonce = new.nonce;
                }
                now.code = new.code;
                now.storage.append(&mut new.storage);
                now.written.append(&mut new.written);
                now.is_changed |= new.is_changed;
            } else {
                self.accounts.insert(address, Some(new));
            }
        }
    }

    /// The place of a code that another thread has, which may not know its bytes.
    fn keep_held(&mut self, held: Held) -> usize {
        let place = self.place_of(held.code.hash);
        if self.codes[place].code.is_missing && !held.code.is_missing {
            self.fill(place, held);
        }
        place
    }

    /// Whether the part under way has asked for an account or a slot that the plan doesn't
    /// have. Then the list that it comes from can't be right.
    pub fn is_off_plan(&self) -> bool {
        self.is_off_plan
    }

    /// Goes to the start of a part of the block.
    pub fn start_part(&mut self, part: u64) {
        self.drop_transaction();
        self.accounts.clear();
        self.problem = None;
        self.is_off_plan = false;
        self.part = part;
        let mut accesses = Accesses::default();
        accesses.part = part;
        self.accesses = Some(accesses);
    }

    /// Keeps a code that has come from the disk.
    pub fn keep_loaded(&mut self, code: Arc<Code>) {
        let place = self.place_of(code.hash);
        if self.codes[place].code.is_missing {
            self.fill(
                place,
                Held {
                    code,
                    is_saved: true,
                    uses: 0,
                },
            );
        }
    }

    /// The same with some that have come between two blocks. They stay when the state goes
    /// elsewhere, but what isn't committed goes now.
    pub fn keep_codes(&mut self, codes: Vec<Arc<Code>>) {
        self.go_to(self.root);
        for code in codes {
            self.keep_loaded(code);
        }
        self.kept_codes = self.codes.len();
    }

    /// How many codes are in memory.
    pub fn count_codes(&self) -> usize {
        self.codes.len()
    }

    /// From now on, codes stay when the state goes back, so that a call that runs again doesn't
    /// read them again. Only for a state that never gets committed.
    pub fn keep_all_codes(&mut self) {
        self.kept_codes = usize::MAX;
    }

    /// Adds what the next part of the block has read and changed elsewhere to the list, and
    /// goes on to the part after that. `change_accounts` then has to change the accounts.
    pub fn add_part(&mut self, next: Accesses) {
        if let Some(accesses) = &mut self.accesses {
            accesses.add_part(next);
            accesses.part += 1;
        }
    }

    /// Whether `whole` has the same changes as the list so far.
    pub fn agrees_with(&self, whole: &Accesses) -> bool {
        match &self.accesses {
            Some(accesses) => accesses.is_start_of(whole),
            None => false,
        }
    }

    /// Goes on with the part under way by a plan, whose list has to agree with all parts before
    /// that. `commit_list` ends this.
    pub fn follow(&mut self, plan: &Arc<Plan>) {
        self.accounts.clear();
        self.part = self.accesses.as_ref().map_or(0, |accesses| accesses.part);
        self.plan = Some(Arc::clone(plan));
    }

    /// Gives the accounts what they have last got in the list so far.
    pub fn change_accounts(&mut self, plan: &Plan) {
        let accesses = match self.accesses.take() {
            Some(accesses) => accesses,
            None => return,
        };
        self.change_by(&accesses, plan);
        self.accesses = Some(accesses);
    }

    fn change_by(&mut self, accesses: &Accesses, plan: &Plan) {
        for (address, touched) in &accesses.accounts {
            let mut slots = Vec::new();
            for (key, changes) in &touched.slots {
                if let Some((_, value)) = changes.last() {
                    slots.push((*key, *value));
                }
            }
            let (balance, nonce) = (touched.balances.last(), touched.nonces.last());
            let code = touched.codes.last();
            if slots.is_empty() && balance.is_none() && nonce.is_none() && code.is_none() {
                continue;
            }
            if !self.accounts.contains_key(address) {
                let before = match plan.first(address, &mut self.nodes, &self.root) {
                    Ok(Some(Some(before))) => Some(before),
                    Ok(_) => None,
                    Err(problem) => {
                        self.note(Unknown::Trie(problem));
                        None
                    }
                };
                let account = before.map(|before| Account {
                    nonce: before.nonce,
                    balance: before.balance,
                    code: self.place_of(before.code_hash),
                    storage: BTreeMap::new(),
                    storage_root: before.storage_root,
                    written: BTreeSet::new(),
                    is_changed: true,
                });
                self.accounts.insert(*address, account);
            }
            let code = code.map(|(_, bytes)| self.add_code(bytes.clone()));
            let place = self.accounts.entry(*address).or_default();
            let mut account = place.take().unwrap_or_else(Account::new);
            account.is_changed = true;
            account.written.extend(slots.iter().map(|(key, _)| *key));
            account.storage.extend(slots);
            if let Some((_, balance)) = balance {
                account.balance = *balance;
            }
            if let Some((_, nonce)) = nonce {
                account.nonce = *nonce;
            }
            if let Some(code) = code {
                account.code = code;
            }
            if !account.is_empty() {
                *place = Some(account);
            }
        }
    }

    /// Returns the whole list, and stops to remember what happens.
    pub fn take_accesses(&mut self) -> Accesses {
        self.accesses.take().unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disk_identity_of_code_that_is_also_a_node() {
        let dir = std::env::temp_dir().join(format!("code-name-{}", std::process::id()));
        let folder = dir.to_str().unwrap();
        let raw = vec![0xc2, 0x20, 1];
        assert!(trie::is_node(&raw));
        let hash = keccak256(&raw);
        let (mut disk, _) = Disk::open(folder).unwrap();
        write_code(&mut disk, &hash, &raw).unwrap();
        let bad = [11; 32];
        disk.add(&other_name(&bad), &raw).unwrap();
        disk.commit(b"code").unwrap();
        drop(disk);
        let (disk, _) = Disk::open(folder).unwrap();
        assert!(!disk.has(&hash).unwrap());
        assert!(disk.has(&other_name(&hash)).unwrap());
        let nodes = Nodes::on(disk);
        assert_eq!(read_code(&nodes, &hash), Ok(raw.clone()));
        assert_eq!(read_code(&nodes, &bad), Err(TrieError::Disk));
        let state = State::at_root(EMPTY_ROOT, nodes, Vec::new());
        assert_eq!(state.find_code(&hash), Some(raw));
        assert_eq!(state.find_code(&bad), None);
        drop(state);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Another encoding of the same value would be another trie.
    #[test]
    fn slots_have_one_encoding() {
        assert_eq!(decode_slot(&[5]), Ok(U256::from_u64(5)));
        assert_eq!(decode_slot(&[0x81, 0x80]), Ok(U256::from_u64(128)));
        for wrong in [&[][..], &[0x80], &[0], &[5, 0], &[0x81, 5], &[0x82, 0, 5]] {
            assert_eq!(decode_slot(wrong), Err(TrieError::Node), "{wrong:?}");
        }
    }

    /// Codes that are on disk leave the memory before they take too much of it, whatever else a
    /// block does with contracts, and those that are used often stay.
    #[test]
    fn old_codes_go() {
        const LIMIT: usize = 1 << 20;
        let path = std::env::temp_dir().join(format!("evm-codes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir(&path).unwrap();
        let mut state = State::new();
        state.set_disk(Disk::open(path.to_str().unwrap()).unwrap().0);
        state.limit_codes(LIMIT);
        let address = |number: u64| {
            let mut out = [7; 20];
            out[12..].copy_from_slice(&number.to_be_bytes());
            out
        };
        let code = |number: u64| {
            let mut out = vec![0x5b; 5000 + number as usize % 100];
            out[..8].copy_from_slice(&number.to_be_bytes());
            out
        };
        let size = |state: &State| -> usize {
            let sizes = state.codes.iter().map(|held| held.code.size());
            sizes.sum()
        };
        let one = U256::from_u64(1);
        let mut roots = Vec::new();
        for round in 0..40 {
            for number in 20 * round..20 * round + 20 {
                // Something else comes while a contract is made.
                let start = state.hold_code(vec![0; 10]);
                state.set_code(&address(number), code(number));
                state.drop_code(start);
            }
            // A payment to a contract doesn't need its code.
            for number in 0..10 * round {
                state.add_balance(&address(number), &one);
            }
            // Two that everybody uses, one that nobody has asked for before, and one that is
            // only in use at first.
            for number in [3, 4, 100 + round, if round < 20 { 5 } else { 4 }] {
                let place = state.code_of(&address(number));
                if number < 20 * round + 20 {
                    assert_eq!(state.code(place).bytes, code(number), "{number} in {round}");
                }
            }
            state.finish_transaction(Fork::Osaka);
            roots.push(state.commit().unwrap());
            // What isn't on disk yet can't go.
            if round % 2 == 0 {
                state.trim_codes();
            }
            for number in 20 * round..20 * round + 20 {
                let hash = keccak256(&code(number));
                assert!(state.held_code(&hash).is_some(), "{number} in {round}");
            }
            state.save(&roots[roots.len() - 1], b"").unwrap();
            assert!(size(&state) <= LIMIT, "{} after {round}", size(&state));
            for number in [3, 4] {
                let hash = keccak256(&code(number));
                assert!(state.held_code(&hash).is_some(), "{number} in {round}");
                assert!(state.shelve().contains_key(&hash), "{number} in {round}");
            }
        }
        for number in [5, 30] {
            assert!(state.held_code(&keccak256(&code(number))).is_none());
        }
        // All are still there, also for other threads.
        let mut other = state.share().unwrap();
        for number in 0..800 {
            for state in [&mut state, &mut other] {
                let place = state.code_of(&address(number));
                assert_eq!(state.code(place).bytes, code(number), "{number}");
            }
        }
        // They don't wait for a save.
        assert!(size(&state) > 4 * LIMIT);
        state.trim_new_codes();
        assert!(size(&state) <= LIMIT);
        // What comes in a trial goes with it, and the others keep their places until then.
        let count = state.count_codes();
        let root = state.root();
        state.start_trial();
        for number in 0..800 {
            state.set_code(&address(number), code(1000 + number));
        }
        state.finish_transaction(Fork::Osaka);
        state.commit().unwrap();
        state.trim_new_codes();
        assert!(state.count_codes() >= count + 800);
        state.end_trial(root);
        assert_eq!(state.count_codes(), count);
        drop((state, other));
        std::fs::remove_dir_all(&path).unwrap();
    }

    /// A few old accounts have slots, but no nonce and no code, so a contract can come there.
    /// What it writes is compared with what was there before the transaction.
    #[test]
    fn a_contract_in_place_of_old_slots() {
        let address = [7; 20];
        let number = U256::from_u64;
        let old = BTreeMap::from([(number(1), number(11)), (number(2), number(22))]);
        // What it writes, whether it destroys itself then, and the slots in the list.
        let cases = [
            ([(1, 7), (2, 22)], false, [Some(7), None]),
            ([(1, 7), (2, 0)], false, [Some(7), Some(0)]),
            ([(1, 0), (2, 22)], false, [Some(0), None]),
            ([(1, 7), (2, 0)], true, [None, None]),
        ];
        let mut first = State::new();
        first.insert_account(address, 0, number(1), Vec::new(), old);
        first.commit().unwrap();
        for (writes, is_destroyed, wanted) in cases {
            for is_read_before in [false, true] {
                let mut state = first.share().unwrap();
                state.start_accesses();
                state.end_part();
                if is_read_before {
                    assert_eq!(state.slot(&address, &number(2)), number(22));
                }
                state.clear_storage(&address);
                state.set_nonce(&address, 1);
                for (key, value) in writes {
                    assert_eq!(state.slot(&address, &number(key)), u256::ZERO);
                    state.set_slot(&address, number(key), number(value));
                }
                if is_destroyed {
                    state.destroyed.insert(address);
                }
                state.finish_transaction(Fork::Amsterdam);
                state.end_part();
                assert_eq!(state.problem(), None);
                let list = state.take_accesses();
                let slots = &list.accounts[&address].slots;
                assert_eq!(slots.len(), 2);
                for (key, value) in [1, 2].into_iter().zip(wanted) {
                    let changes: Vec<_> =
                        value.map(|value| (1, number(value))).into_iter().collect();
                    assert_eq!(slots[&number(key)], changes, "{writes:?} {is_destroyed}");
                }
            }
        }
    }
}
