// Blocks from before the merge: what they pay, which uncles they can have, how
// hard they have to be, and when the merge comes. The official tests cover the
// rules of each fork in much more detail.

use std::collections::BTreeMap;

use chain::{
    Config, Error, Head, Header, MAINNET_DEPOSIT_CONTRACT, NO_OMMERS, Rules, execute_block,
    next_base_fee, next_difficulty,
};
use evm::{Address, State};
use hashes::keccak256;
use trie::EMPTY_ROOT;
use u256::U256;

const MINER: Address = [0xaa; 20];
const OTHER_MINER: Address = [0xbb; 20];
const ETHER: u64 = 1_000_000_000_000_000_000;

/// A network with Homestead, then London from block 5 on, and then the merge.
fn config(terminal_difficulty: u64) -> Config {
    Config {
        chain_id: 1,
        deposit_contract: MAINNET_DEPOSIT_CONTRACT,
        before_merge: vec![(0, Rules::HOMESTEAD), (5, Rules::LONDON)],
        terminal_difficulty: U256::from_u64(terminal_difficulty),
        dao_block: None,
        other_blocks: Vec::new(),
        forks: vec![(0, Rules::PARIS)],
        end: None,
    }
}

fn first() -> Head {
    let mut state = State::new();
    state.insert_account([1; 20], 0, u256::ONE, Vec::new(), BTreeMap::new());
    let mut header = empty_header();
    header.state_root = state.commit().unwrap();
    header.difficulty = U256::from_u64(200_000);
    header.gas_limit = 8_000_000;
    header.hash = keccak256(&header.encode(Rules::HOMESTEAD.fork));
    Head::new(header, state)
}

fn empty_header() -> Header {
    Header {
        ommers_hash: NO_OMMERS,
        transactions_root: EMPTY_ROOT,
        receipts_root: EMPTY_ROOT,
        logs_bloom: vec![0; 256],
        nonce: vec![0; 8],
        ..Header::default()
    }
}

/// The header of an empty block after `parent`, as the rules want it, except for
/// its state.
fn next(config: &Config, parent: &Header, coinbase: Address) -> (Header, Rules) {
    let number = parent.number + 1;
    let rules = config.rules_of(number, 0, &u256::ONE).unwrap();
    let mut header = Header {
        parent_hash: parent.hash,
        coinbase,
        number,
        timestamp: parent.timestamp + 12,
        gas_limit: parent.gas_limit,
        ..empty_header()
    };
    header.difficulty = next_difficulty(parent, header.timestamp, &rules).unwrap();
    if config.starts_london(number) {
        header.gas_limit *= 2;
        header.base_fee = U256::from_u64(1_000_000_000);
    } else if rules.fork >= Rules::LONDON.fork {
        header.base_fee = next_base_fee(parent).unwrap();
    }
    (header, rules)
}

/// Puts a block together that pays these amounts.
fn seal(
    head: &Head,
    mut header: Header,
    rules: &Rules,
    ommers: &[Vec<u8>],
    pays: &[(Address, u64)],
) -> Vec<u8> {
    let mut state = head.state.clone();
    for (address, amount) in pays {
        state.add_balance(address, &U256::from_u64(*amount));
    }
    header.state_root = state.commit().unwrap();
    let mut list = Vec::new();
    rlp::put_list(&mut list, &ommers.concat());
    header.ommers_hash = keccak256(&list);
    let mut fields = header.encode(rules.fork);
    rlp::put_list(&mut fields, &[]);
    fields.extend(list);
    let mut block = Vec::new();
    rlp::put_list(&mut block, &fields);
    block
}

/// A valid block without uncles.
fn add(config: &Config, head: &Head, reward: u64) -> Head {
    let (header, rules) = next(config, &head.header, MINER);
    let block = seal(head, header, &rules, &[], &[(MINER, reward)]);
    execute_block(config, head, &block).unwrap()
}

#[test]
fn blocks_pay_for_themselves_and_for_uncles() {
    let config = config(u64::MAX);
    let first = first();
    let one = add(&config, &first, 5 * ETHER);
    let two = add(&config, &one, 5 * ETHER);

    // Someone else has found another block at the height of the second one.
    let (uncle, rules) = next(&config, &one.header, OTHER_MINER);
    let uncle = uncle.encode(rules.fork);
    let (header, rules) = next(&config, &two.header, MINER);
    // A part for the uncle, and as much as one 32nd for who has brought it.
    let pays = [
        (MINER, 5 * ETHER + 5 * ETHER / 32),
        (OTHER_MINER, 5 * ETHER / 8 * 7),
    ];
    let ommers = [uncle];
    let block = seal(&two, header, &rules, &ommers, &pays);
    let mut three = execute_block(&config, &two, &block).unwrap();
    assert_eq!(
        three.state.balance(&OTHER_MINER),
        U256::from_u64(5 * ETHER / 8 * 7)
    );

    // The same uncle doesn't count twice.
    let (header, rules) = next(&config, &three.header, MINER);
    let block = seal(&three, header, &rules, &ommers, &pays);
    assert_eq!(
        execute_block(&config, &three, &block).unwrap_err(),
        Error::Ommers
    );
}

#[test]
fn some_uncles_are_not_valid() {
    let config = config(u64::MAX);
    let first = first();
    let one = add(&config, &first, 5 * ETHER);
    let two = add(&config, &one, 5 * ETHER);
    let (header, rules) = next(&config, &two.header, MINER);
    let pays = [(MINER, 5 * ETHER)];

    // A brother of the block, a block of the chain, and one that has nothing to do
    // with it.
    let (brother, _) = next(&config, &two.header, OTHER_MINER);
    let mut stranger = next(&config, &one.header, OTHER_MINER).0;
    stranger.parent_hash = [7; 32];
    for ommer in [brother, two.header.clone(), stranger] {
        let ommers = [ommer.encode(rules.fork)];
        let block = seal(&two, header.clone(), &rules, &ommers, &pays);
        let error = execute_block(&config, &two, &block).unwrap_err();
        assert_eq!(error, Error::Ommers);
    }

    // One that is too easy to find.
    let mut easy = next(&config, &one.header, OTHER_MINER).0;
    easy.difficulty = U256::from_u64(131_072);
    let ommers = [easy.encode(rules.fork)];
    let block = seal(&two, header, &rules, &ommers, &pays);
    let error = execute_block(&config, &two, &block).unwrap_err();
    assert_eq!(error, Error::Difficulty);
}

#[test]
fn the_merge_comes_with_enough_work() {
    // The first block has a difficulty of 200,000, and so about has each other.
    let config = config(1_100_000);
    let mut head = first();
    for _ in 0..4 {
        head = add(&config, &head, 5 * ETHER);
    }
    // London starts with twice the gas limit, a base fee, and a smaller reward.
    head = add(&config, &head, 2 * ETHER);
    assert_eq!(head.header.gas_limit, 16_000_000);
    assert_eq!(head.header.base_fee, U256::from_u64(1_000_000_000));

    let merged = |head: &Head| {
        let mut header = next(&config, &head.header, MINER).0;
        header.difficulty = u256::ZERO;
        seal(head, header, &Rules::PARIS, &[], &[])
    };
    let first = first();
    // Such a block has a base fee, and so its parent lacks one.
    let mut header = next(&config, &first.header, MINER).0;
    header.difficulty = u256::ZERO;
    header.base_fee = next_base_fee(&first.header).unwrap();
    let block = seal(&first, header, &Rules::PARIS, &[], &[]);
    let error = execute_block(&config, &first, &block).unwrap_err();
    assert_eq!(error, Error::Merge);
    let next_head = execute_block(&config, &head, &merged(&head)).unwrap();

    // There is no way back.
    for head in [head, next_head] {
        let (mut header, rules) = next(&config, &head.header, MINER);
        if head.header.difficulty.is_zero() {
            header.difficulty = U256::from_u64(131_072);
        }
        let block = seal(&head, header, &rules, &[], &[(MINER, 2 * ETHER)]);
        let error = execute_block(&config, &head, &block).unwrap_err();
        assert_eq!(error, Error::Merge);
    }
}

#[test]
fn the_difficulty_follows_the_time() {
    let mut parent = first().header;
    parent.number = 9;
    parent.difficulty = U256::from_u64(2_048_000);
    let after = |parent: &Header, seconds: u64, rules: &Rules| {
        let found = next_difficulty(parent, parent.timestamp + seconds, rules);
        found.unwrap().to_u64().unwrap()
    };
    // One step is a 2048th.
    assert_eq!(after(&parent, 12, &Rules::FRONTIER), 2_049_000);
    assert_eq!(after(&parent, 13, &Rules::FRONTIER), 2_047_000);
    assert_eq!(after(&parent, 9, &Rules::HOMESTEAD), 2_049_000);
    assert_eq!(after(&parent, 19, &Rules::HOMESTEAD), 2_048_000);
    assert_eq!(after(&parent, 35, &Rules::HOMESTEAD), 2_046_000);
    assert_eq!(after(&parent, 9999, &Rules::HOMESTEAD), 1_949_000);
    assert_eq!(after(&parent, 9, &Rules::BYZANTIUM), 2_048_000);
    parent.ommers_hash = [1; 32];
    assert_eq!(after(&parent, 9, &Rules::BYZANTIUM), 2_049_000);
    // The bomb doubles every 100,000 blocks, with a delay in later forks.
    parent.number = 399_999;
    assert_eq!(after(&parent, 19, &Rules::HOMESTEAD), 2_048_004);
    parent.number = 3_399_999;
    assert_eq!(after(&parent, 18, &Rules::BYZANTIUM), 2_048_004);
    // It never gets easier than this.
    parent.number = 9;
    parent.difficulty = U256::from_u64(131_072);
    assert_eq!(after(&parent, 9999, &Rules::HOMESTEAD), 131_072);
}

#[test]
fn the_gas_limit_has_63_bits() {
    let config = config(u64::MAX);
    let mut first = first();
    first.header.gas_limit = (1 << 63) - 1;
    first.header.hash = keccak256(&first.header.encode(Rules::HOMESTEAD.fork));
    let first = Head::new(first.header, first.state);
    let (mut header, rules) = next(&config, &first.header, MINER);
    let pays = [(MINER, 5 * ETHER)];
    let block = seal(&first, header.clone(), &rules, &[], &pays);
    assert!(execute_block(&config, &first, &block).is_ok());
    header.gas_limit += 1;
    let block = seal(&first, header, &rules, &[], &pays);
    let error = execute_block(&config, &first, &block).unwrap_err();
    assert_eq!(error, Error::GasLimit);
}

/// Some test networks have all forks from the start, and a first block with a
/// difficulty. geth, Reth and ethrex then go by the time alone.
#[test]
fn a_first_block_with_difficulty_has_the_forks_of_its_time() {
    let mut config = config(200_000);
    config.forks.push((0, Rules::SHANGHAI));
    config.forks.push((60, Rules::CANCUN));
    let difficulty = U256::from_u64(200_000);
    let fork_at = |timestamp| config.rules_of(0, timestamp, &difficulty).unwrap().fork;
    assert_eq!(fork_at(0), Rules::SHANGHAI.fork);
    assert_eq!(fork_at(60), Rules::CANCUN.fork);

    // Any later block with one is refused.
    let parent = first().header;
    let rules = config.rules_of(1, 12, &difficulty).unwrap();
    let block = Header {
        parent_hash: parent.hash,
        number: 1,
        timestamp: 12,
        gas_limit: parent.gas_limit,
        base_fee: next_base_fee(&parent).unwrap(),
        difficulty,
        ..empty_header()
    };
    assert_eq!(
        block.validate(&parent, &config, &rules),
        Err(Error::ProofOfWork)
    );
}
