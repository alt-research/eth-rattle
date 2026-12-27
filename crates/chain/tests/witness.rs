// Blocks with a witness that lacks something. Whatever that is, nobody can say then that the
// block isn't valid.

use std::collections::BTreeMap;

use chain::{
    Attributes, Choosing, Config, Error, Head, Header, MAINNET_DEPOSIT_CONTRACT, NO_OMMERS, Rules,
    encode_block, execute_block, next_difficulty, system_contracts,
};
use evm::{Address, State, Unknown, delegation_to};
use hashes::keccak256;
use rlp::{put_bytes, put_list, put_u64, put_u256};
use trie::{EMPTY_ROOT, TrieError, ordered_root};
use u256::U256;

const CONTRACT: Address = [0xcc; 20];
const MINER: Address = [0xaa; 20];
const GWEI: u64 = 1_000_000_000;
const ETHER: u64 = GWEI * GWEI;
/// What `CLEARING` costs: 21,000 and two pushes with a store, of which half comes back.
const GAS_USED: u64 = 13_003;
/// Sets slot 0 to zero.
const CLEARING: [u8; 5] = [0x60, 0, 0x60, 0, 0x55];

fn number(digits: &str) -> U256 {
    let mut bytes = Vec::new();
    for place in (0..digits.len()).step_by(2) {
        bytes.push(u8::from_str_radix(&digits[place..place + 2], 16).unwrap());
    }
    U256::from_be_slice(&bytes)
}

/// The addresses with the private keys 1 and 2.
fn sender() -> Address {
    number("7e5f4552091a69125d5dfcb7b8c2659029395bdf").to_address()
}
fn other_sender() -> Address {
    number("2b5ad5c4795c026514f8317c7a215e218dccd6cf").to_address()
}

/// A call to the contract.
fn call() -> Vec<u8> {
    signed(1, 0, 50_000, &CONTRACT)
}

/// Adds a signature by a private key with the nonce 1, which is for tests only.
fn put_signature(fields: &mut Vec<u8>, message: &[u8], first: u64, key: u64) {
    let order = number("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
    let r = number("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
    let product = r.mul_mod(&U256::from_u64(key), &order);
    let s = U256::from_be_slice(&keccak256(message)).add_mod(&product, &order);
    let other = order.wrapping_sub(&s);
    let (parity, s) = if other < s { (1, other) } else { (0, s) };
    put_u64(fields, first + parity);
    put_u256(fields, &r);
    put_u256(fields, &s);
}

fn signed(key: u64, nonce: u64, gas: u64, to: &Address) -> Vec<u8> {
    let mut fields = Vec::new();
    put_u64(&mut fields, nonce);
    put_u64(&mut fields, GWEI);
    put_u64(&mut fields, gas);
    put_bytes(&mut fields, to);
    put_u64(&mut fields, 0);
    put_bytes(&mut fields, &[]);
    let mut message = Vec::new();
    put_list(&mut message, &fields);
    put_signature(&mut fields, &message, 27, key);
    let mut out = Vec::new();
    put_list(&mut out, &fields);
    out
}

/// Delegates the sender's account to each of these after another (EIP-7702). The key is 1.
fn delegating(nonce: u64, targets: &[Address]) -> Vec<u8> {
    let mut all = Vec::new();
    for (index, target) in targets.iter().enumerate() {
        let mut one = Vec::new();
        put_u64(&mut one, 1);
        put_bytes(&mut one, target);
        put_u64(&mut one, nonce + 1 + index as u64);
        let mut message = vec![5];
        put_list(&mut message, &one);
        put_signature(&mut one, &message, 0, 1);
        put_list(&mut all, &one);
    }
    let mut fields = Vec::new();
    put_u64(&mut fields, 1);
    put_u64(&mut fields, nonce);
    put_u64(&mut fields, 0);
    put_u64(&mut fields, GWEI);
    put_u64(&mut fields, 200_000);
    put_bytes(&mut fields, &targets[0]);
    put_u64(&mut fields, 0);
    put_bytes(&mut fields, &[]);
    put_list(&mut fields, &[]);
    put_list(&mut fields, &all);
    let mut message = vec![4];
    put_list(&mut message, &fields);
    put_signature(&mut fields, &message, 0, 1);
    let mut out = vec![4];
    put_list(&mut out, &fields);
    out
}

const OTHER_MINER: Address = [0xbb; 20];

fn config() -> Config {
    Config {
        chain_id: 1,
        deposit_contract: MAINNET_DEPOSIT_CONTRACT,
        before_merge: vec![(0, Rules::HOMESTEAD)],
        terminal_difficulty: U256::from_u64(u64::MAX),
        dao_block: None,
        other_blocks: Vec::new(),
        forks: vec![(0, Rules::PARIS)],
        end: None,
    }
}

fn empty_header() -> Header {
    Header {
        ommers_hash: NO_OMMERS,
        transactions_root: EMPTY_ROOT,
        receipts_root: EMPTY_ROOT,
        logs_bloom: vec![0; 256],
        nonce: vec![0; 8],
        gas_limit: 8_000_000,
        ..Header::default()
    }
}

fn first() -> Head {
    let mut state = State::new();
    let funds = U256::from_u64(ETHER);
    state.insert_account(sender(), 0, funds, Vec::new(), BTreeMap::new());
    // The two slots are apart in the trie. Without the first, the second takes all of it.
    let slots = BTreeMap::from([(u256::ZERO, u256::ONE), (u256::ONE, u256::ONE)]);
    state.insert_account(CONTRACT, 1, u256::ZERO, CLEARING.to_vec(), slots);
    let mut header = empty_header();
    header.state_root = state.commit().unwrap();
    header.difficulty = U256::from_u64(200_000);
    header.hash = keccak256(&header.encode(Rules::HOMESTEAD.fork));
    Head::new(header, state)
}

fn next(parent: &Header, coinbase: Address) -> Header {
    let timestamp = parent.timestamp + 12;
    Header {
        parent_hash: parent.hash,
        coinbase,
        number: parent.number + 1,
        timestamp,
        difficulty: next_difficulty(parent, timestamp, &Rules::HOMESTEAD).unwrap(),
        ..empty_header()
    }
}

/// A block that takes a slot away, and what comes after that. Before Byzantium the receipt has
/// the root of the state at this point.
fn clearing(parent: &Head) -> Vec<u8> {
    let mut state = parent.state.clone();
    let fee = U256::from_u64(GAS_USED * GWEI);
    state.set_nonce(&sender(), 1);
    state.set_balance(&sender(), U256::from_u64(ETHER).wrapping_sub(&fee));
    state.set_slot(&CONTRACT, u256::ZERO, u256::ZERO);
    state.add_balance(&MINER, &fee);
    let mut receipt = Vec::new();
    put_bytes(&mut receipt, &state.commit().unwrap());
    put_u64(&mut receipt, GAS_USED);
    put_bytes(&mut receipt, &[0; 256]);
    put_list(&mut receipt, &[]);
    let mut whole = Vec::new();
    put_list(&mut whole, &receipt);

    let mut header = next(&parent.header, MINER);
    state.add_balance(&MINER, &U256::from_u64(5 * ETHER));
    header.state_root = state.commit().unwrap();
    header.gas_used = GAS_USED;
    header.transactions_root = ordered_root(&[call()]);
    header.receipts_root = ordered_root(&[whole]);
    encode_block(&header.encode(Rules::HOMESTEAD.fork), &[call()], None)
}

#[test]
fn a_receipt_with_a_root_needs_all_nodes() {
    let config = config();
    let first = first();
    let block = clearing(&first);
    execute_block(&config, &first, &block).unwrap();
    let witness = first.clone().witness(&config, &block).unwrap();
    // The top of the state and its leaves, and those of the slots.
    assert_eq!(witness.nodes.len(), 6);

    let run = |nodes: Vec<Vec<u8>>, codes: Vec<Vec<u8>>| {
        let parent = Head::from_witness(vec![first.header.clone()], nodes, codes).unwrap();
        execute_block(&config, &parent, &block).map(|head| head.header.hash)
    };
    assert!(run(witness.nodes.clone(), witness.codes.clone()).is_ok());
    let is_unknown = |found: Result<_, Error>| matches!(found, Err(Error::Unknown(_)));
    assert!(is_unknown(run(witness.nodes.clone(), Vec::new())));
    for left_out in 0..witness.nodes.len() {
        let mut nodes = witness.nodes.clone();
        nodes.remove(left_out);
        let found = run(nodes, witness.codes.clone());
        assert!(is_unknown(found), "without {left_out}: {found:?}");
    }
}

/// An empty block with these ommers, which pays for them.
fn with_ommers(head: &Head, ommers: &[Header]) -> (Header, Vec<u8>) {
    let mut header = next(&head.header, MINER);
    let mut state = head.state.clone();
    let mut list = Vec::new();
    for ommer in ommers {
        list.extend(ommer.encode(Rules::HOMESTEAD.fork));
        let share = 8 - (header.number - ommer.number);
        state.add_balance(&ommer.coinbase, &U256::from_u64(5 * ETHER / 8 * share));
    }
    let own = 5 * ETHER + ommers.len() as u64 * (5 * ETHER / 32);
    state.add_balance(&MINER, &U256::from_u64(own));
    header.state_root = state.commit().unwrap();
    let mut encoded = Vec::new();
    put_list(&mut encoded, &list);
    header.ommers_hash = keccak256(&encoded);
    let raw = header.encode(Rules::HOMESTEAD.fork);
    header.hash = keccak256(&raw);
    let mut fields = raw;
    put_list(&mut fields, &[]);
    fields.extend(encoded);
    let mut block = Vec::new();
    put_list(&mut block, &fields);
    (header, block)
}

/// The headers before a block say whether one of those has ommers, but not which. So nobody
/// can say then whether the block has one a second time.
#[test]
fn ommers_that_nobody_knows_leave_a_block_unknown() {
    let config = config();
    let first = first();
    let mut headers = vec![first.header.clone()];
    let mut heads = vec![first];
    let mut add = |ommers: &[Header]| {
        let parent = heads.last().unwrap();
        let (header, block) = with_ommers(parent, ommers);
        let head = execute_block(&config, parent, &block).unwrap();
        assert_eq!(head.header.hash, header.hash);
        headers.push(header.clone());
        heads.push(head);
        header
    };
    let one = add(&[]);
    let two = add(&[]);
    // One beside the second block, which the third one has, and one beside the third.
    let mut second = next(&one, OTHER_MINER);
    second.hash = keccak256(&second.encode(Rules::HOMESTEAD.fork));
    let mut third = next(&two, OTHER_MINER);
    third.hash = keccak256(&third.encode(Rules::HOMESTEAD.fork));
    add(&[second.clone()]);

    let parent = heads.last().unwrap();
    let check = |ommer: &Header| {
        let block = with_ommers(parent, std::slice::from_ref(ommer)).1;
        let known = execute_block(&config, parent, &block).map(|_| ()).err();
        // Another one of the same miner needs the same nodes, and nobody has had it.
        let mut other = ommer.clone();
        other.extra_data = vec![1];
        let new = with_ommers(parent, &[other]).1;
        let nodes = parent.clone().witness(&config, &new).unwrap().nodes;
        let alone = Head::from_witness(headers.clone(), nodes, Vec::new()).unwrap();
        let unknown = execute_block(&config, &alone, &block).map(|_| ()).err();
        (known, unknown)
    };
    let list = TrieError::Missing(headers.last().unwrap().ommers_hash);
    let unknown = Error::Unknown(Unknown::Trie(list));
    assert_eq!(check(&second), (Some(Error::Ommers), Some(unknown)));
    // The third block can't have one from its own height, so this one is new for sure.
    assert_eq!(check(&third), (None, None));
}

/// A code that a block's own transactions bring isn't in its witness, also if some account has it
/// already. Here nobody has the new one after its transaction, so that only those who run all of
/// that know the code.
#[test]
fn a_code_that_comes_and_goes_is_known_after_that() {
    const BUSY: Address = [0xb0; 20];
    const LIBRARY: Address = [0x11; 20];
    const DELEGATED: Address = [0x22; 20];
    let rules = Rules::PRAGUE;
    let config = Config {
        before_merge: Vec::new(),
        terminal_difficulty: u256::ZERO,
        forks: vec![(0, rules)],
        ..config()
    };
    let mut state = State::new();
    let mut add = |address: Address, balance: u64, code: Vec<u8>| {
        let balance = U256::from_u64(balance);
        state.insert_account(address, 0, balance, code, BTreeMap::new());
    };
    for (_, address) in system_contracts(&config, &rules) {
        add(address, 0, vec![0]);
    }
    add(sender(), ETHER, Vec::new());
    add(other_sender(), ETHER, Vec::new());
    add(MINER, 1, Vec::new());
    // Goes round until its gas is gone, so that others run ahead meanwhile.
    add(BUSY, 0, vec![0x5b, 0x5f, 0x56]);
    let delegation = delegation_to(&LIBRARY);
    add(DELEGATED, 0, delegation.clone());
    let mut header = empty_header();
    header.withdrawals_root = EMPTY_ROOT;
    header.gas_limit = 30_000_000;
    header.base_fee = U256::from_u64(GWEI);
    header.state_root = state.commit().unwrap();
    header.hash = keccak256(&header.encode(rules.fork));
    let first = Head::new(header, state);

    let transactions = [
        signed(2, 0, 20_000_000, &BUSY),
        delegating(0, &[LIBRARY, [0; 20]]),
        signed(2, 1, 100_000, &DELEGATED),
    ];
    let wanted = Attributes {
        timestamp: 12,
        prev_randao: [0; 32],
        coinbase: MINER,
        withdrawals: Vec::new(),
        parent_beacon_root: [0; 32],
        slot_number: 0,
        gas_limit: 30_000_000,
        listed: Vec::new(),
    };
    let built = first
        .clone()
        .build(&config, &wanted, &transactions, Choosing::most(u64::MAX))
        .unwrap();
    assert_eq!(built.transactions, transactions);
    let header = built.header.encode(rules.fork);
    let block = encode_block(&header, &built.transactions, Some(&[]));

    let witness = first.clone().witness(&config, &block).unwrap();
    assert!(!witness.codes.contains(&delegation));
    for _ in 0..10 {
        let (nodes, codes) = (witness.nodes.clone(), witness.codes.clone());
        let parent = Head::from_witness(vec![first.header.clone()], nodes, codes).unwrap();
        let found = execute_block(&config, &parent, &block);
        assert_eq!(found.map(|head| head.header.hash), Ok(keccak256(&header)));
    }
}
