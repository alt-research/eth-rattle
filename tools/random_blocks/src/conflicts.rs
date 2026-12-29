//! Random blocks whose transactions share a few accounts and slots, so that nearly each depends
//! on those before it, and what is wrong with others that are nearly the same.

use std::collections::BTreeMap;

use chain::{
    Attributes, BLOB_GAS, Built, Choosing, Config, Error, Head, Header, MAINNET_DEPOSIT_CONTRACT,
    NO_OMMERS, Rules, encode_block, requests_hash, system_contracts,
};
use evm::{Accesses, Address, Fork, State, delegation_to};
use hashes::keccak256;
use rlp::{put_bytes, put_list, put_u64, put_u256};
use trie::{EMPTY_ROOT, ordered_root};
use u256::U256;

use crate::accounts::Account;
use crate::dice::Dice;

const KEYS: u64 = 6;
const CONTRACTS: u64 = 7;
const SLOTS: u64 = 5;
const GWEI: u64 = 1_000_000_000;

/// What names the log of a deposit.
const DEPOSIT_EVENT: [u8; 32] = [
    0x64, 0x9b, 0xbc, 0x62, 0xd0, 0xe3, 0x13, 0x42, 0xaf, 0xea, 0x4e, 0x5c, 0xd8, 0x2d, 0x40, 0x49,
    0xe7, 0xe1, 0xee, 0x91, 0x2f, 0xc0, 0x88, 0x9a, 0xa7, 0x90, 0x80, 0x3b, 0xe3, 0x90, 0x38, 0xc5,
];

/// When the second fork of the network `step` comes: its first block is the first of Amsterdam.
const STEP: u64 = 15_000;

const FORKS: [(&str, Rules); 9] = [
    ("step", Rules::AMSTERDAM),
    ("paris", Rules::PARIS),
    ("shanghai", Rules::SHANGHAI),
    ("cancun", Rules::CANCUN),
    ("prague", Rules::PRAGUE),
    ("osaka", Rules::BPO2),
    ("amsterdam", Rules::AMSTERDAM),
    ("bogota", Rules::BOGOTA),
    ("bogota1", Rules::BOGOTA1),
];

fn contract(index: u64) -> Address {
    [0xc0 + index as u8; 20]
}

/// An account before the first block.
pub struct First {
    pub address: Address,
    pub nonce: u64,
    pub balance: U256,
    pub code: Vec<u8>,
    pub storage: BTreeMap<U256, U256>,
}

pub struct Network {
    pub config: Config,
    pub rules: Rules,
    /// Those of the first block
    pub before: Rules,
    pub accounts: Vec<First>,
    keys: Vec<Account>,
    /// Whether the contracts of the protocol only store something, as the real ones do.
    is_plain: bool,
}

impl Network {
    fn some_address(&self, dice: &mut Dice) -> Address {
        match dice.below(10) {
            0..=4 => contract(dice.below(CONTRACTS)),
            5..=7 => dice.pick(&self.keys).address,
            // Nobody at first, or a precompiled contract.
            8 => [0x70 + dice.below(4) as u8; 20],
            _ => {
                let mut out = [0; 20];
                out[19] = 1 + dice.below(4) as u8;
                out
            }
        }
    }
}

/// A program whose parts each leave the stack as it was.
struct Code<'a> {
    bytes: Vec<u8>,
    network: &'a Network,
    is_of_protocol: bool,
}

impl Code<'_> {
    fn push(&mut self, bytes: &[u8]) {
        self.bytes.push(0x5f + bytes.len() as u8);
        self.bytes.extend_from_slice(bytes);
    }

    fn small(&mut self, dice: &mut Dice, end: u64) {
        self.bytes.extend_from_slice(&[0x60, dice.below(end) as u8]);
    }

    /// Something that may be different after other transactions.
    fn value(&mut self, dice: &mut Dice) {
        match dice.below(12) {
            0..=3 => {
                self.small(dice, SLOTS);
                self.bytes.push(0x54);
            }
            4 | 5 => {
                let address = self.network.some_address(dice);
                self.push(&address);
                // BALANCE, EXTCODESIZE or EXTCODEHASH
                self.bytes.push(dice.pick(&[0x31, 0x31, 0x3b, 0x3f]));
            }
            // SELFBALANCE, and the balance of the coinbase
            6 => self.bytes.push(0x47),
            7 => self.bytes.extend_from_slice(&[0x41, 0x31]),
            8 => self.of_the_block(dice),
            9 => {
                // CALLDATALOAD, BLOCKHASH or MLOAD
                self.small(dice, 40);
                self.bytes.push(dice.pick(&[0x35, 0x40, 0x51]));
            }
            _ => self.small(dice, 4),
        }
    }

    /// Something that is the same for the whole block or transaction.
    fn of_the_block(&mut self, dice: &mut Dice) {
        let fork = self.network.rules.fork;
        // ORIGIN, CALLER, CALLVALUE, CALLDATASIZE, CODESIZE, RETURNDATASIZE, COINBASE, TIMESTAMP,
        // NUMBER, PREVRANDAO, GASLIMIT, CHAINID and BASEFEE
        let mut all = vec![
            0x32, 0x33, 0x34, 0x36, 0x38, 0x3d, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x48,
        ];
        if !self.is_of_protocol {
            // GASPRICE
            all.push(0x3a);
        }
        if fork >= Fork::Cancun {
            // BLOBBASEFEE
            all.push(0x4a);
        }
        if fork >= Fork::Amsterdam {
            // SLOTNUM
            all.push(0x4b);
        }
        if fork >= Fork::Cancun && dice.one_in(4) {
            // BLOBHASH
            self.small(dice, 3);
            self.bytes.push(0x49);
        } else {
            self.bytes.push(dice.pick(&all));
        }
    }

    fn store(&mut self, dice: &mut Dice) {
        self.value(dice);
        if dice.one_in(2) {
            self.value(dice);
            // ADD, MUL, SUB or XOR
            self.bytes.push(dice.pick(&[0x01, 0x02, 0x03, 0x18]));
        }
        self.small(dice, SLOTS);
        self.bytes.push(0x55);
    }

    fn part(&mut self, dice: &mut Dice, depth: u64) {
        match dice.below(16) {
            0..=4 => self.store(dice),
            5 => {
                self.bytes.push(0x5f);
                self.small(dice, SLOTS);
                self.bytes.push(0x55);
            }
            6..=8 => {
                // A call with all but a 64th of the gas, or with little.
                for _ in 0..4 {
                    self.bytes.push(0x5f);
                }
                let kind = dice.pick(&[0xf1, 0xf1, 0xf1, 0xf4, 0xfa]);
                if kind == 0xf1 {
                    if dice.one_in(3) {
                        self.value(dice);
                    } else {
                        self.small(dice, 3);
                    }
                }
                let address = self.network.some_address(dice);
                self.push(&address);
                if dice.one_in(4) {
                    self.push(&[dice.below(200) as u8, 0]);
                } else {
                    self.bytes.push(0x5a);
                }
                self.bytes.extend_from_slice(&[kind, 0x50]);
            }
            9 => {
                // LOG1 with a value
                self.value(dice);
                self.bytes.extend_from_slice(&[0x5f, 0x5f, 0xa1]);
            }
            10 if depth == 0 => {
                // Creates something that may be there already, or end itself at once.
                let mut inner = Code {
                    bytes: Vec::new(),
                    network: self.network,
                    is_of_protocol: self.is_of_protocol,
                };
                inner.part(dice, 1);
                if dice.one_in(3) {
                    let to = self.network.some_address(dice);
                    inner.push(&to);
                    inner.bytes.push(0xff);
                } else if dice.one_in(2) {
                    inner.small(dice, 3);
                    inner.bytes.extend_from_slice(&[0x5f, 0xf3]);
                }
                let size = inner.bytes.len();
                for (i, part) in inner.bytes.chunks(32).enumerate() {
                    let mut word = [0; 32];
                    word[..part.len()].copy_from_slice(part);
                    self.push(&word);
                    self.push(&[32 * i as u8]);
                    self.bytes.push(0x52);
                }
                let kind = dice.pick(&[0xf0, 0xf5]);
                if kind == 0xf5 {
                    self.small(dice, 2);
                }
                self.push(&(size as u16).to_be_bytes());
                self.bytes.push(0x5f);
                self.small(dice, 2);
                self.bytes.extend_from_slice(&[kind, 0x50]);
            }
            11 | 12 if depth < 3 => {
                // Goes over the next part if a value is zero.
                self.value(dice);
                self.bytes.push(0x15);
                self.push(&[0, 0]);
                let place = self.bytes.len();
                self.bytes.push(0x57);
                self.part(dice, depth + 1);
                let end = (self.bytes.len() as u16).to_be_bytes();
                self.bytes[place - 2..place].copy_from_slice(&end);
                self.bytes.push(0x5b);
            }
            13 => {
                // Turns round as often as a value says, up to 63 times.
                self.value(dice);
                self.bytes.extend_from_slice(&[0x60, 63, 0x16]);
                let start = (self.bytes.len() as u16).to_be_bytes();
                // JUMPDEST DUP1 ISZERO PUSH2 end JUMPI, 1 SWAP1 SUB, PUSH2 start JUMP, end
                self.bytes.extend_from_slice(&[0x5b, 0x80, 0x15]);
                let end = (self.bytes.len() as u16 + 12).to_be_bytes();
                self.push(&end);
                self.bytes.extend_from_slice(&[0x57, 0x60, 1, 0x90, 0x03]);
                self.push(&start);
                self.bytes.extend_from_slice(&[0x56, 0x5b, 0x50]);
            }
            14 => {
                // What is left of the gas
                self.bytes.push(0x5a);
                self.small(dice, SLOTS);
                self.bytes.push(0x55);
            }
            _ => {
                self.value(dice);
                self.bytes.push(0x50);
            }
        }
    }

    fn end(&mut self, dice: &mut Dice) {
        match dice.below(12) {
            0 => {
                let address = self.network.some_address(dice);
                self.push(&address);
                self.bytes.push(0xff);
            }
            1 => self.bytes.extend_from_slice(&[0x5f, 0x5f, 0xfd]),
            2 => self.bytes.push(0xfe),
            _ => self.bytes.push(0x00),
        }
    }
}

fn some_code(network: &Network, dice: &mut Dice) -> Vec<u8> {
    let mut code = Code {
        bytes: Vec::new(),
        network,
        is_of_protocol: false,
    };
    for _ in 0..1 + dice.below(6) {
        code.part(dice, 0);
    }
    code.end(dice);
    code.bytes
}

fn network(name: &str, rules: Rules, is_plain: bool) -> Network {
    let is_step = name == "step";
    let before = if is_step { Rules::BPO2 } else { rules };
    Network {
        before,
        config: Config {
            chain_id: 1,
            deposit_contract: MAINNET_DEPOSIT_CONTRACT,
            before_merge: Vec::new(),
            terminal_difficulty: u256::ZERO,
            dao_block: None,
            other_blocks: Vec::new(),
            forks: match is_step {
                true => vec![(0, before), (STEP, rules)],
                false => vec![(0, rules)],
            },
            end: None,
        },
        rules,
        accounts: Vec::new(),
        keys: (0..KEYS).map(|i| Account::of_key(77 + i)).collect(),
        is_plain,
    }
}

/// What a contract of the protocol does: mostly nothing, or it returns some bytes, and maybe it
/// also changes something before that. A few fail, and then no block can be right.
fn system_code(network: &Network, dice: &mut Dice) -> Vec<u8> {
    let mut code = Code {
        bytes: Vec::new(),
        network,
        is_of_protocol: true,
    };
    if dice.one_in(4) {
        return vec![0];
    }
    for _ in 0..dice.below(4) {
        match network.is_plain {
            true => code.store(dice),
            false => code.part(dice, 0),
        }
    }
    let end = if dice.one_in(40) { 0xfd } else { 0xf3 };
    // Mostly there are no requests.
    match dice.one_in(3) {
        true => code.small(dice, 100),
        false => code.bytes.push(0x5f),
    }
    code.bytes.extend_from_slice(&[0x5f, end]);
    code.bytes
}

/// The contract that people deposit with, which here says whatever it is told to.
fn depositing() -> Vec<u8> {
    // CALLDATACOPY of all, and a LOG1 of that
    let mut code = vec![0x36, 0x5f, 0x5f, 0x37, 0x7f];
    code.extend_from_slice(&DEPOSIT_EVENT);
    code.extend_from_slice(&[0x36, 0x5f, 0xa1, 0x00]);
    code
}

/// What a deposit says, or something that is nearly that.
fn deposit(dice: &mut Dice) -> Vec<u8> {
    let mut data = vec![0; 576];
    for (index, (place, size)) in [(160, 48), (256, 32), (320, 8), (384, 96), (512, 8)]
        .into_iter()
        .enumerate()
    {
        data[32 * index + 30..32 * index + 32].copy_from_slice(&(place as u16).to_be_bytes());
        data[place + 31] = size;
        data[place + 32] = dice.any() as u8;
    }
    match dice.below(24) {
        0 => data[dice.below(576) as usize] ^= 1,
        1 => data.push(0),
        _ => {}
    }
    data
}

/// A first block with some contracts, and room for only a few transactions.
fn first(network: &mut Network, dice: &mut Dice) -> Head {
    let fork = network.before.fork;
    let mut accounts = Vec::new();
    let mut add = |address: Address, nonce, balance, code, storage| {
        accounts.push(First {
            address,
            nonce,
            balance,
            code,
            storage,
        });
    };
    for key in &network.keys {
        let balance = match dice.below(4) {
            0 => U256::from_u64(GWEI * dice.below(4_000_000)),
            _ => U256::from_u128(1 << 80),
        };
        let mut code = Vec::new();
        if fork >= Fork::Prague && dice.one_in(3) {
            code = delegation_to(&contract(dice.below(CONTRACTS)));
        }
        add(key.address, dice.below(2), balance, code, BTreeMap::new());
    }
    for index in 0..CONTRACTS {
        let mut storage = BTreeMap::new();
        for slot in 0..SLOTS {
            if dice.one_in(2) {
                let value = U256::from_u64(1 + dice.below(5));
                storage.insert(U256::from_u64(slot), value);
            }
        }
        let code = some_code(network, dice);
        let balance = U256::from_u64(dice.below(4));
        add(contract(index), 1, balance, code, storage);
    }
    for (_, address) in system_contracts(&network.config, &network.rules) {
        let code = match address == MAINNET_DEPOSIT_CONTRACT {
            true => depositing(),
            false => system_code(network, dice),
        };
        add(address, 1, u256::ZERO, code, BTreeMap::new());
    }
    let mut state = State::new();
    for one in &accounts {
        let (code, storage) = (one.code.clone(), one.storage.clone());
        state.insert_account(one.address, one.nonce, one.balance, code, storage);
    }
    network.accounts = accounts;

    let gas_limit = 1_000_000 + dice.below(12_000_000);
    let mut header = Header {
        ommers_hash: NO_OMMERS,
        transactions_root: EMPTY_ROOT,
        receipts_root: EMPTY_ROOT,
        withdrawals_root: EMPTY_ROOT,
        logs_bloom: vec![0; 256],
        nonce: vec![0; 8],
        gas_limit,
        // What the next base fee depends on.
        gas_used: dice.below(gas_limit + 1),
        base_fee: match dice.below(4) {
            0 => U256::from_u64(dice.below(20)),
            _ => U256::from_u64(GWEI),
        },
        timestamp: match network.config.forks.len() {
            1 => 12,
            _ => STEP - 12 + dice.below(12),
        },
        slot_number: if fork >= Fork::Amsterdam {
            dice.below(3)
        } else {
            0
        },
        requests_hash: requests_hash(&[]),
        ..Header::default()
    };
    if fork >= Fork::Cancun {
        header.excess_blob_gas = BLOB_GAS * dice.below(600);
        header.blob_gas_used = BLOB_GAS * dice.below(network.before.blob_max + 1);
    }
    if fork >= Fork::Amsterdam {
        header.access_list_hash = NO_OMMERS;
    }
    header.state_root = state.commit().expect("a first state");
    let raw = header.encode(fork);
    let (header, _) = Header::decode(&raw, &network.config).expect("a first header");
    Head::new(header, state)
}

/// A type of transactions that the fork has.
fn some_kind(fork: Fork, dice: &mut Dice) -> u8 {
    match dice.below(10) {
        0 => 0,
        1 => 1,
        2 if fork >= Fork::Cancun => 3,
        3 | 4 if fork >= Fork::Prague => 4,
        _ => 2,
    }
}

/// A signed transaction of a type from one of the accounts.
fn transaction(network: &Network, kind: u8, nonces: &mut [u64], dice: &mut Dice) -> Vec<u8> {
    let who = dice.below(KEYS) as usize;
    let nonce = if dice.one_in(30) {
        dice.below(6)
    } else {
        nonces[who] += 1;
        nonces[who] - 1
    };
    // Without a chain, an old one is for all of them.
    let has_chain = kind > 0 || dice.one_in(2);
    let mut fields = Vec::new();
    if kind > 0 {
        put_u64(&mut fields, if dice.one_in(60) { 2 } else { 1 });
    }
    put_u64(&mut fields, nonce);
    if kind > 1 {
        put_u64(&mut fields, dice.below(3) * GWEI);
    }
    put_u64(&mut fields, 20 * GWEI);
    put_u64(&mut fields, 21_000 + dice.below(700_000));
    let is_creation = kind < 3 && dice.one_in(8);
    let mut data = Vec::new();
    if is_creation {
        put_bytes(&mut fields, &[]);
        put_u64(&mut fields, dice.below(3));
        data = some_code(network, dice);
        if dice.one_in(2) {
            // Leaves a contract of no code, or of one byte.
            data.pop();
            data.extend_from_slice(&[0x60, dice.below(2) as u8, 0x5f, 0xf3]);
        }
    } else {
        let mut to = network.some_address(dice);
        if network.rules.fork >= Fork::Prague && dice.one_in(16) {
            to = MAINNET_DEPOSIT_CONTRACT;
            data = deposit(dice);
        } else if dice.one_in(3) {
            // Many of them make a call cost at least so much.
            let size = [4, 40, 3000][dice.below(3) as usize];
            data = dice.small_bytes(size);
        }
        put_bytes(&mut fields, &to);
        let value = match dice.below(6) {
            0 => U256::from_u64(GWEI * dice.below(4_000_000)),
            1 => U256::from_u128((1 << 80) - dice.below(1 << 60) as u128),
            _ => U256::from_u64(dice.below(4)),
        };
        put_u256(&mut fields, &value);
    }
    put_bytes(&mut fields, &data);
    if kind > 0 {
        put_access_list(&mut fields, network, dice);
    }
    if kind == 3 {
        put_u64(&mut fields, dice.below(100) * GWEI);
        let mut hashes = Vec::new();
        for _ in 0..1 + dice.below(7) {
            let version = if dice.one_in(40) { 2 } else { 1 };
            put_bytes(&mut hashes, &[version; 32]);
        }
        put_list(&mut fields, &hashes);
    }
    if kind == 4 {
        let mut all = Vec::new();
        for _ in 0..1 + dice.below(3) {
            let who = dice.below(KEYS) as usize;
            let mut one = Vec::new();
            put_u64(&mut one, dice.below(2));
            let to = match dice.below(4) {
                0 => [0; 20],
                _ => network.some_address(dice),
            };
            put_bytes(&mut one, &to);
            put_u64(&mut one, nonces[who]);
            nonces[who] += 1;
            put_signature(&mut one, &network.keys[who], Some(5), 0);
            put_list(&mut all, &one);
        }
        put_list(&mut fields, &all);
    }
    let key = &network.keys[who];
    if kind == 0 {
        put_old_signature(&mut fields, key, has_chain);
    } else {
        put_signature(&mut fields, key, Some(kind), 0);
    }
    let mut out = Vec::new();
    if kind > 0 {
        out.push(kind);
    }
    put_list(&mut out, &fields);
    out
}

/// Names some accounts and slots that a transaction may use, some of them twice.
fn put_access_list(fields: &mut Vec<u8>, network: &Network, dice: &mut Dice) {
    let mut all = Vec::new();
    if dice.one_in(3) {
        for _ in 0..1 + dice.below(4) {
            let mut slots = Vec::new();
            for _ in 0..dice.below(4) {
                put_bytes(&mut slots, &U256::from_u64(dice.below(SLOTS)).to_be_bytes());
            }
            let mut one = Vec::new();
            put_bytes(&mut one, &network.some_address(dice));
            put_list(&mut one, &slots);
            put_list(&mut all, &one);
        }
    }
    put_list(fields, &all);
}

/// The signature of a transaction of type 0, for this chain (EIP-155) or for any.
fn put_old_signature(fields: &mut Vec<u8>, key: &Account, has_chain: bool) {
    if !has_chain {
        return put_signature(fields, key, None, 27);
    }
    let start = fields.len();
    put_u64(fields, 1);
    put_u64(fields, 0);
    put_u64(fields, 0);
    let mut signature = fields.clone();
    put_signature(&mut signature, key, None, 37);
    let signature = signature[fields.len()..].to_vec();
    fields.truncate(start);
    fields.extend(signature);
}

/// Adds a signature for what is in a list so far, maybe after a byte. The first number says which
/// of two keys it is.
fn put_signature(fields: &mut Vec<u8>, key: &Account, before: Option<u8>, first: u64) {
    let mut message: Vec<u8> = before.into_iter().collect();
    put_list(&mut message, fields);
    let signature = key.sign(&keccak256(&message));
    put_u64(fields, first + signature.odd as u64);
    put_u256(fields, &U256::from_be_bytes(&signature.r));
    put_u256(fields, &U256::from_be_bytes(&signature.s));
}

fn build(
    network: &Network,
    head: &Head,
    candidates: &[Vec<u8>],
    dice: &mut Dice,
) -> Result<Built, Error> {
    let mut withdrawals = Vec::new();
    if network.rules.fork >= Fork::Shanghai {
        for index in 0..dice.below(3) {
            withdrawals.push(withdrawal(
                index,
                &network.some_address(dice),
                dice.below(3),
            ));
        }
    }
    let wanted = Attributes {
        timestamp: head.header.timestamp + 12,
        prev_randao: [3; 32],
        coinbase: network.some_address(dice),
        withdrawals,
        parent_beacon_root: [4; 32],
        slot_number: head.header.slot_number + 1,
        gas_limit: head.header.gas_limit - 500 + dice.below(1000),
        listed: Vec::new(),
    };
    let choosing = Choosing::most(u64::MAX);
    head.clone()
        .build(&network.config, &wanted, candidates, choosing)
}

fn withdrawal(index: u64, to: &Address, amount: u64) -> Vec<u8> {
    let mut fields = Vec::new();
    put_u64(&mut fields, index);
    put_u64(&mut fields, 1);
    put_bytes(&mut fields, to);
    put_u64(&mut fields, amount);
    let mut out = Vec::new();
    put_list(&mut out, &fields);
    out
}

/// A block and its list, with its parts still apart.
#[derive(Clone)]
pub struct Case {
    pub header: Header,
    pub transactions: Vec<Vec<u8>>,
    pub withdrawals: Vec<Vec<u8>>,
    pub requests: Vec<Vec<u8>>,
    pub list: Vec<u8>,
}

impl Case {
    pub fn encode(&self, rules: &Rules) -> Vec<u8> {
        let has_withdrawals = rules.fork >= Fork::Shanghai;
        encode_block(
            &self.header.encode(rules.fork),
            &self.transactions,
            has_withdrawals.then_some(&self.withdrawals[..]),
        )
    }

    /// Changes something, and the hash or the root that stands for it. Says what.
    /// `near` are addresses that may matter, and `refused` transactions without a place there.
    pub fn spoil(
        &mut self,
        fork: Fork,
        near: &[Address],
        refused: &[Vec<u8>],
        dice: &mut Dice,
    ) -> String {
        let way = dice.below(if fork >= Fork::Amsterdam { 20 } else { 14 });
        match way {
            0..5 => self.spoil_transactions(way, refused, dice),
            5 => self.header.coinbase = dice.pick(near),
            6 => self.header.gas_used ^= 1 << dice.below(20),
            7 if fork >= Fork::Shanghai => {
                let to = dice.pick(near);
                self.withdrawals.push(withdrawal(9, &to, dice.below(2)));
            }
            8..12 => self.spoil_header(fork, dice),
            12 => self.header.prev_randao[0] ^= 1,
            14.. => {
                if way >= 17 {
                    // Anything in its bytes: another order, something twice, a missing part, another place
                    self.list = crate::hostile::changed(&self.list, dice);
                } else {
                    let mut list = Accesses::decode(&self.list).expect("its own list");
                    spoil_list(&mut list, near, dice);
                    self.list = list.encode();
                }
                self.header.access_list_hash = keccak256(&self.list);
            }
            _ => self.header.gas_used += 1,
        }
        self.header.transactions_root = ordered_root(&self.transactions);
        if fork >= Fork::Shanghai {
            self.header.withdrawals_root = ordered_root(&self.withdrawals);
        }
        format!("way {way}")
    }

    fn spoil_transactions(&mut self, way: u64, refused: &[Vec<u8>], dice: &mut Dice) {
        let count = self.transactions.len() as u64;
        let place = dice.below(count.max(1)) as usize;
        match way {
            0 if count > 0 => {
                self.transactions.remove(place);
            }
            1 if count > 1 => self.transactions.swap(place, (place + 1) % count as usize),
            2 if count > 0 => {
                let copy = self.transactions[place].clone();
                self.transactions.insert(dice.below(count) as usize, copy);
            }
            3 if count > 0 => {
                let bytes = &mut self.transactions[place];
                let cut = dice.below(bytes.len() as u64) as usize;
                match dice.below(4) {
                    // Two in the place of one, or one in the place of two.
                    0 => {
                        let rest = bytes.split_off(cut);
                        self.transactions.insert(place + 1, rest);
                    }
                    1 if place > 0 => {
                        let more = self.transactions.remove(place);
                        self.transactions[place - 1].extend(more);
                    }
                    // One wrong bit, which can also make it another transaction.
                    _ => bytes[cut] ^= 1 << dice.below(8),
                }
            }
            _ if !refused.is_empty() => {
                let more = dice.pick(refused);
                let place = dice.below(count + 1) as usize;
                self.transactions.insert(place, more);
            }
            _ => self.header.gas_used += 1,
        }
    }

    /// Lets the header say something else. Some of that is right too.
    fn spoil_header(&mut self, fork: Fork, dice: &mut Dice) {
        let header = &mut self.header;
        match dice.below(20) {
            0 => header.base_fee = header.base_fee.wrapping_add(&u256::ONE),
            1 => header.gas_limit = header.gas_limit - 4000 + dice.below(8000),
            2 => header.gas_limit = dice.below(6000),
            3 => header.timestamp = header.timestamp - 14 + dice.below(15),
            4 => header.number = dice.below(4),
            5 => header.extra_data = vec![7; 30 + dice.below(5) as usize],
            6 => header.difficulty = u256::ONE,
            7 => header.nonce[7] = 1,
            8 => header.ommers_hash[0] ^= 1,
            9 => header.parent_hash[0] ^= 1,
            10 => header.state_root[0] ^= 1,
            11 => header.receipts_root[0] ^= 1,
            12 => header.logs_bloom[dice.below(256) as usize] ^= 1,
            13 if fork >= Fork::Cancun => header.excess_blob_gas ^= BLOB_GAS,
            14 if fork >= Fork::Cancun => header.excess_blob_gas += 1,
            15 if fork >= Fork::Cancun => header.blob_gas_used ^= BLOB_GAS,
            16 if fork >= Fork::Cancun => header.parent_beacon_root[0] ^= 1,
            17 if fork >= Fork::Prague => header.requests_hash[0] ^= 1,
            18 if fork >= Fork::Amsterdam => header.access_list_hash[0] ^= 1,
            19 if fork >= Fork::Amsterdam => header.slot_number = dice.below(4),
            _ => header.timestamp += dice.below(3),
        }
    }
}

/// A first block and one that comes after it.
pub struct Round {
    pub name: &'static str,
    pub network: Network,
    pub head: Head,
    pub case: Case,
    /// The transactions that had no place in there.
    pub refused: Vec<Vec<u8>>,
}

impl Network {
    /// All accounts of the first block, a precompiled contract, and nobody.
    pub fn near(&self) -> Vec<Address> {
        let mut out: Vec<Address> = self.accounts.iter().map(|one| one.address).collect();
        let mut precompiled = [0; 20];
        precompiled[19] = 4;
        out.extend([precompiled, [0x70; 20], [0x71; 20]]);
        out
    }
}

impl Round {
    /// Nothing if the network has another fork than the wanted one, or if a contract of the
    /// protocol fails, so that there is no block. For others, the contracts of the protocol
    /// are plain.
    pub fn new(dice: &mut Dice, wanted: Option<&str>, is_for_others: bool) -> Option<Round> {
        let (name, rules) = dice.pick(&FORKS);
        if wanted.is_some_and(|wanted| wanted != name) {
            return None;
        }
        let mut network = network(name, rules, is_for_others);
        let head = first(&mut network, dice);
        Round::after(name, network, head, dice)
    }

    /// Another block after this one. `head` is this one, whose state is all in memory.
    pub fn next(self, head: Head, dice: &mut Dice) -> Option<Round> {
        Round::after(self.name, self.network, head, dice)
    }

    fn after(name: &'static str, network: Network, head: Head, dice: &mut Dice) -> Option<Round> {
        let mut nonces: Vec<u64> = Vec::new();
        let mut state = head.state.clone();
        for key in &network.keys {
            nonces.push(state.nonce(&key.address));
        }
        let count = 1 + dice.below(40);
        // Only the oldest type goes into a block without a string around it.
        let are_old = dice.one_in(6);
        let mut candidates = Vec::new();
        for _ in 0..count {
            let kind = match are_old {
                true => 0,
                false => some_kind(network.rules.fork, dice),
            };
            candidates.push(transaction(&network, kind, &mut nonces, dice));
        }
        let built = match build(&network, &head, &candidates, dice) {
            Ok(built) => built,
            Err(Error::SystemContract | Error::DepositLog) => return None,
            Err(error) => panic!("no block of {name}: {error:?}"),
        };
        candidates.retain(|raw| !built.transactions.contains(raw));
        Some(Round {
            name,
            network,
            head,
            case: Case {
                header: built.header,
                transactions: built.transactions,
                withdrawals: built.withdrawals,
                requests: built.requests,
                list: built.access_list,
            },
            refused: candidates,
        })
    }
}

fn spoil_list(list: &mut Accesses, near: &[Address], dice: &mut Dice) {
    let addresses: Vec<Address> = list.accounts.keys().copied().collect();
    let address = dice.pick(&addresses);
    let part = dice.below(12);
    let account = list.accounts.entry(address).or_default();
    match dice.below(14) {
        0 => {
            list.accounts.remove(&address);
        }
        1 => {
            let more = dice.pick(near);
            list.accounts.entry(more).or_default();
        }
        2 => {
            account.balances.pop();
        }
        3 => {
            if let Some((_, balance)) = account.balances.last_mut() {
                *balance = balance.wrapping_add(&u256::ONE);
            }
        }
        4 => {
            if let Some((part, _)) = account.balances.last_mut() {
                *part += 1;
            }
        }
        5 => {
            account.nonces.pop();
        }
        6 => {
            if let Some((_, nonce)) = account.nonces.last_mut() {
                *nonce += 1;
            }
        }
        7 => {
            account.codes.pop();
        }
        8 => {
            account.codes.clear();
            account.codes.push((part, vec![0]));
        }
        9 => {
            let slot = U256::from_u64(dice.below(SLOTS));
            account.slots.remove(&slot);
        }
        10 => {
            let slot = U256::from_u64(dice.below(SLOTS));
            account.slots.entry(slot).or_default();
        }
        11 => {
            let slot = U256::from_u64(dice.below(SLOTS));
            let value = U256::from_u64(dice.below(4));
            account.slots.insert(slot, vec![(part, value)]);
        }
        12 => {
            account.balances.clear();
            account.balances.push((part, U256::from_u128(1 << 80)));
        }
        _ => {
            for changes in account.slots.values_mut() {
                if let Some((_, value)) = changes.last_mut() {
                    *value = value.wrapping_add(&u256::ONE);
                }
            }
        }
    }
}
