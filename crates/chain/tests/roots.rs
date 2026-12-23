// Blocks with a wrong root in their header. With many transactions, other threads make some
// of the roots meanwhile, and what is wrong with a block has to stay the same.

use std::collections::BTreeMap;

use chain::{
    Attributes, Choosing, Config, Error, Head, Header, MAINNET_DEPOSIT_CONTRACT, NO_OMMERS, Rules,
    encode_block, execute_block,
};
use evm::State;
use hashes::keccak256;
use rlp::{put_bytes, put_list, put_u64, put_u256};
use trie::EMPTY_ROOT;
use u256::U256;

const CONTRACT: [u8; 20] = [0xcc; 20];
const GWEI: u64 = 1_000_000_000;

fn number(digits: &str) -> U256 {
    let mut bytes = Vec::new();
    for place in (0..digits.len()).step_by(2) {
        bytes.push(u8::from_str_radix(&digits[place..place + 2], 16).unwrap());
    }
    U256::from_be_slice(&bytes)
}

/// A call to the contract, signed by the private key 1 with the nonce 1, which is for tests
/// only.
fn call(nonce: u64) -> Vec<u8> {
    let mut fields = Vec::new();
    put_u64(&mut fields, nonce);
    put_u64(&mut fields, 100 * GWEI);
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
        before_merge: Vec::new(),
        terminal_difficulty: u256::ZERO,
        dao_block: None,
        other_blocks: Vec::new(),
        forks: vec![(0, Rules::PARIS)],
        end: None,
    }
}

fn first() -> Head {
    let mut state = State::new();
    // This address has the private key 1.
    let mut sender = [0; 20];
    let whole = number("7e5f4552091a69125d5dfcb7b8c2659029395bdf").to_be_bytes();
    sender.copy_from_slice(&whole[12..]);
    let funds = U256::from_u64(GWEI * GWEI);
    state.insert_account(sender, 0, funds, Vec::new(), BTreeMap::new());
    // Counts in slot 0, and logs with a topic.
    let code = vec![
        0x60, 0, 0x54, 0x60, 1, 0x01, 0x60, 0, 0x55, 0x60, 7, 0x60, 0, 0x60, 0, 0xa1, 0,
    ];
    state.insert_account(CONTRACT, 1, u256::ZERO, code, BTreeMap::new());
    let mut header = Header {
        ommers_hash: NO_OMMERS,
        transactions_root: EMPTY_ROOT,
        receipts_root: EMPTY_ROOT,
        logs_bloom: vec![0; 256],
        nonce: vec![0; 8],
        gas_limit: 30_000_000,
        base_fee: U256::from_u64(GWEI),
        ..Header::default()
    };
    header.state_root = state.commit().unwrap();
    header.hash = keccak256(&header.encode(Rules::PARIS.fork));
    Head::new(header, state)
}

#[test]
fn the_first_wrong_root_counts() {
    let config = config();
    for count in [0, 1, 15, 16, 17, 60] {
        let transactions: Vec<Vec<u8>> = (0..count).map(call).collect();
        let wanted = Attributes {
            timestamp: 12,
            prev_randao: [1; 32],
            coinbase: [2; 20],
            withdrawals: Vec::new(),
            parent_beacon_root: [0; 32],
            slot_number: 0,
            gas_limit: 30_000_000,
            listed: Vec::new(),
        };
        let choosing = Choosing {
            has_all: true,
            most_gas: u64::MAX,
            time: None,
            extra_data: Vec::new(),
        };
        let built = first()
            .build(&config, &wanted, &transactions, choosing)
            .unwrap();
        assert_eq!(built.transactions.len() as u64, count);

        // Each bit says that something is wrong.
        for wrong in 0..16 {
            let mut header = built.header.clone();
            if wrong & 1 != 0 {
                header.transactions_root[3] ^= 1;
            }
            if wrong & 2 != 0 {
                header.receipts_root[4] ^= 1;
            }
            if wrong & 4 != 0 {
                header.logs_bloom[5] ^= 1;
            }
            if wrong & 8 != 0 {
                header.state_root[6] ^= 1;
            }
            let block = encode_block(&header.encode(Rules::PARIS.fork), &transactions, None);
            let start = first();
            let result = execute_block(&config, &start, &block);
            match wrong {
                0 => assert_eq!(result.unwrap().header.hash, built.header.hash),
                _ if wrong & 1 != 0 => {
                    assert_eq!(result.err(), Some(Error::TransactionsRoot));
                }
                _ if wrong & 2 != 0 => assert_eq!(result.err(), Some(Error::ReceiptsRoot)),
                _ if wrong & 4 != 0 => assert_eq!(result.err(), Some(Error::LogsBloom)),
                _ => assert_eq!(result.err(), Some(Error::StateRoot)),
            }

            // The same head still takes the right block after a wrong one.
            let mut head = first();
            let extras = chain::Extras::default();
            assert_eq!(head.advance(&config, &block, extras).is_ok(), wrong == 0);
            if wrong != 0 {
                let right =
                    encode_block(&built.header.encode(Rules::PARIS.fork), &transactions, None);
                head.advance(&config, &right, chain::Extras::default())
                    .unwrap();
                assert_eq!(head.header.state_root, built.header.state_root);
            }
        }
    }
}
