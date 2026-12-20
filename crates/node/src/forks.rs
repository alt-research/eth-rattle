// What this node knows of the network's forks, and how far back its answers go.

use chain::{Config, system_contracts};
use evm::{Fork, Hash, is_precompile};
use json::Json;
use p2p::eth::{ForkId, fork_ids};

use crate::answer::Answer;
use crate::node::Node;
use crate::show::{data, object, quantity};

fn since(number: u64) -> Json {
    object(vec![
        ("disabled", Json::Bool(false)),
        ("oldestBlock", quantity(number)),
    ])
}

/// The oldest blocks that each kind of question can be about.
pub fn capabilities(node: &Node) -> Answer {
    let header = node.head_header();
    let state = node.oldest_state();
    let receipts = node.oldest();
    let blocks = node.blocks_from();
    Ok(object(vec![
        (
            "head",
            object(vec![
                ("number", quantity(header.number)),
                ("hash", data(&header.hash)),
            ]),
        ),
        ("state", since(state)),
        ("tx", since(blocks)),
        ("logs", since(receipts)),
        ("receipts", since(receipts)),
        ("blocks", since(blocks)),
        ("stateproofs", since(state)),
    ]))
}

/// The forks of a network, as nodes name them to each other by EIP-2124 and
/// EIP-6122.
pub struct Forks {
    /// The first blocks of those from before the merge, without any at the very
    /// beginning.
    numbers: Vec<u64>,
    /// When the others have started.
    times: Vec<u64>,
    /// How nodes call the time up to each of them, and the one after the last.
    ids: Vec<ForkId>,
}

fn sorted(mut all: Vec<u64>, after: u64) -> Vec<u64> {
    all.sort();
    all.dedup();
    all.retain(|fork| *fork > after);
    all
}

impl Forks {
    /// The forks after the first block, which has this hash and time.
    pub fn new(config: &Config, first: &Hash, start: u64) -> Forks {
        let mut numbers = config.other_blocks.clone();
        numbers.extend(config.dao_block);
        for (number, _) in &config.before_merge {
            numbers.push(*number);
        }
        let mut times = Vec::new();
        for (time, rules) in &config.forks {
            // The merge had no time that was known before.
            if rules.fork != Fork::Paris {
                times.push(*time);
            }
        }
        let numbers = sorted(numbers, 0);
        let times = sorted(times, start);
        let mut all = numbers.clone();
        all.extend_from_slice(&times);
        Forks {
            ids: fork_ids(first, &all),
            numbers,
            times,
        }
    }

    /// The one that a block belongs to.
    pub fn at(&self, number: u64, time: u64) -> ForkId {
        let mut passed = 0;
        while passed < self.numbers.len() && self.numbers[passed] <= number {
            passed += 1;
        }
        if passed == self.numbers.len() {
            for fork in &self.times {
                passed += (*fork <= time) as usize;
            }
        }
        self.ids[passed]
    }

    /// Whether another node is in a fork that this chain has.
    pub fn has(&self, id: &ForkId) -> bool {
        self.ids.iter().any(|known| known.sum == id.sum)
    }
}

/// What the precompiled contracts are called in EIP-7910, from address 1 on.
const PRECOMPILES: [&str; 17] = [
    "ECREC",
    "SHA256",
    "RIPEMD160",
    "ID",
    "MODEXP",
    "BN254_ADD",
    "BN254_MUL",
    "BN254_PAIRING",
    "BLAKE2F",
    "KZG_POINT_EVALUATION",
    "BLS12_G1ADD",
    "BLS12_G1MSM",
    "BLS12_G2ADD",
    "BLS12_G2MSM",
    "BLS12_PAIRING_CHECK",
    "BLS12_MAP_FP_TO_G1",
    "BLS12_MAP_FP2_TO_G2",
];

fn precompiles(fork: Fork) -> Json {
    let mut out = Vec::new();
    let mut address = [0u8; 20];
    for name in PRECOMPILES {
        address[19] += 1;
        if is_precompile(fork, &address) {
            out.push((name, data(&address)));
        }
    }
    address[18] = 1;
    address[19] = 0;
    if is_precompile(fork, &address) {
        out.push(("P256VERIFY", data(&address)));
    }
    object(out)
}

fn number(value: u64) -> Json {
    Json::Number(format!("{value}"))
}

/// The forks now, next and last, by EIP-7910. Those up to the merge have no time.
pub fn show_config(node: &Node) -> Answer {
    let config = &node.config;
    let start = node
        .block(&node.first)
        .map_or(0, |known| known.header.timestamp);
    let ids = Forks::new(config, &node.first, start);
    let now = node.head_header().timestamp;
    let mut current = Json::Null;
    let mut next = Json::Null;
    let mut last = Json::Null;
    for (time, rules) in &config.forks {
        if rules.fork == Fork::Paris {
            continue;
        }
        let blobs = if rules.fork >= Fork::Cancun {
            object(vec![
                ("target", number(rules.blob_target)),
                ("max", number(rules.blob_max)),
                ("baseFeeUpdateFraction", number(rules.blob_fraction)),
            ])
        } else {
            Json::Null
        };
        let mut contracts = Vec::new();
        for (name, address) in system_contracts(config, rules) {
            contracts.push((name, data(&address)));
        }
        let fork = object(vec![
            (
                "activationTime",
                number(if *time > start { *time } else { 0 }),
            ),
            ("blobSchedule", blobs),
            ("chainId", quantity(config.chain_id)),
            ("forkId", data(&ids.at(u64::MAX, *time).sum)),
            ("precompiles", precompiles(rules.fork)),
            ("systemContracts", object(contracts)),
        ]);
        if *time <= now {
            current = fork;
        } else {
            if next == Json::Null {
                next = fork.clone();
            }
            last = fork;
        }
    }
    Ok(object(vec![
        ("current", current),
        ("next", next),
        ("last", last),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mainnet_forks() {
        let first = [
            0xd4, 0xe5, 0x67, 0x40, 0xf8, 0x76, 0xae, 0xf8, 0xc0, 0x10, 0xb8, 0x6a, 0x40, 0xd5,
            0xf5, 0x67, 0x45, 0xa1, 0x18, 0xd0, 0x90, 0x6a, 0x34, 0xe6, 0x9a, 0xec, 0x8c, 0x0d,
            0xb1, 0xcb, 0x8f, 0xa3,
        ];
        let forks = Forks::new(&Config::mainnet(), &first, 0);
        let known = [
            (0, 0, 0xfc64_ec04, 1_150_000),
            (1_920_000, 0, 0x91d1_f948, 2_463_000),
            (7_279_999, 0, 0xa00b_c324, 7_280_000),
            (7_280_000, 0, 0x668d_b0af, 9_069_000),
            (15_050_000, 0, 0xf0af_d0e3, 1_681_338_455),
            (20_000_000, 1_681_338_454, 0xf0af_d0e3, 1_681_338_455),
            (30_000_000, 1_710_338_135, 0x9f3d_2254, 1_746_612_311),
            (30_000_000, 1_767_747_671, 0x07c9_462e, 1_800_974_423),
            (30_000_000, 1_800_974_423, 0xb580_19c7, 0),
        ];
        for (number, time, sum, next) in known {
            let id = forks.at(number, time);
            assert_eq!((u32::from_be_bytes(id.sum), id.next), (sum, next));
        }
    }
}
