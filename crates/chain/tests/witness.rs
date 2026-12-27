// Blocks with a witness that lacks something. Whatever that is, nobody can say then that the
// block isn't valid.

use std::collections::BTreeMap;

use chain::{
    Config, Error, Head, Header, MAINNET_DEPOSIT_CONTRACT, NO_OMMERS, Rules, encode_block,
    execute_block, next_difficulty,
};
use evm::{Address, State};
use hashes::keccak256;
use rlp::{put_bytes, put_list, put_u64, put_u256};
use trie::{EMPTY_ROOT, ordered_root};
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

/// The address with the private key 1.
fn sender() -> Address {
    number("7e5f4552091a69125d5dfcb7b8c2659029395bdf").to_address()
}

/// A call to the contract, signed by the private key 1 with the nonce 1, which is for tests
/// only.
fn call() -> Vec<u8> {
    let mut fields = Vec::new();
    put_u64(&mut fields, 0);
    put_u64(&mut fields, GWEI);
    put_u64(&mut fields, 50_000);
    put_bytes(&mut fields, &CONTRACT);
    put_u64(&mut fields, 0);
    put_bytes(&mut fields, &[]);
    let mut message = Vec::new();
    put_list(&mut message, &fields);

    let order = number("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
    let r = number("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
    let s = U256::from_be_slice(&keccak256(&message)).add_mod(&r, &order);
    let other = order.wrapping_sub(&s);
    let (parity, s) = if other < s { (1, other) } else { (0, s) };
    put_u64(&mut fields, 27 + parity);
    put_u256(&mut fields, &r);
    put_u256(&mut fields, &s);
    let mut out = Vec::new();
    put_list(&mut out, &fields);
    out
}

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
