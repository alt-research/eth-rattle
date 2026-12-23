// When each fork starts, and what it sets for blobs.

use evm::{Address, EMPTY_CODE, Fork, State};
use u256::U256;

use crate::block::{BUILDER_KEYS, BUILDER_KEYS_0, VALIDATOR_KEYS, VALIDATOR_KEYS_0};

/// The gas of one blob.
pub const BLOB_GAS: u64 = 1 << 17;
/// What EIP-7918 takes as the execution cost of a blob.
const BLOB_BASE_COST: u64 = 1 << 13;

/// The rules of a fork. Those that only change the numbers for blobs, or how the
/// difficulty grows, count as forks here too.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Rules {
    pub fork: Fork,
    /// How many blobs a block should have.
    pub blob_target: u64,
    /// How many blobs a block can have.
    pub blob_max: u64,
    /// How slowly the price of blobs moves.
    pub blob_fraction: u64,
    /// By how many blocks the growth of the difficulty has been put off.
    pub bomb_delay: u64,
}

impl Rules {
    pub const FRONTIER: Rules = Rules {
        fork: Fork::Frontier,
        blob_target: 0,
        blob_max: 0,
        blob_fraction: 1,
        bomb_delay: 0,
    };
    pub const HOMESTEAD: Rules = Rules {
        fork: Fork::Homestead,
        ..Rules::FRONTIER
    };
    pub const TANGERINE: Rules = Rules {
        fork: Fork::Tangerine,
        ..Rules::FRONTIER
    };
    pub const SPURIOUS: Rules = Rules {
        fork: Fork::Spurious,
        ..Rules::FRONTIER
    };
    pub const BYZANTIUM: Rules = Rules {
        fork: Fork::Byzantium,
        bomb_delay: 3_000_000,
        ..Rules::FRONTIER
    };
    pub const CONSTANTINOPLE: Rules = Rules {
        fork: Fork::Constantinople,
        bomb_delay: 5_000_000,
        ..Rules::FRONTIER
    };
    pub const PETERSBURG: Rules = Rules {
        fork: Fork::Petersburg,
        ..Rules::CONSTANTINOPLE
    };
    pub const ISTANBUL: Rules = Rules {
        fork: Fork::Istanbul,
        ..Rules::CONSTANTINOPLE
    };
    pub const MUIR_GLACIER: Rules = Rules {
        bomb_delay: 9_000_000,
        ..Rules::ISTANBUL
    };
    pub const BERLIN: Rules = Rules {
        fork: Fork::Berlin,
        ..Rules::MUIR_GLACIER
    };
    pub const LONDON: Rules = Rules {
        fork: Fork::London,
        bomb_delay: 9_700_000,
        ..Rules::FRONTIER
    };
    pub const ARROW_GLACIER: Rules = Rules {
        bomb_delay: 10_700_000,
        ..Rules::LONDON
    };
    pub const GRAY_GLACIER: Rules = Rules {
        bomb_delay: 11_400_000,
        ..Rules::LONDON
    };
    pub const PARIS: Rules = Rules {
        fork: Fork::Paris,
        ..Rules::FRONTIER
    };
    pub const SHANGHAI: Rules = Rules {
        fork: Fork::Shanghai,
        ..Rules::PARIS
    };
    pub const CANCUN: Rules = Rules {
        fork: Fork::Cancun,
        blob_target: 3,
        blob_max: 6,
        blob_fraction: 3_338_477,
        ..Rules::PARIS
    };
    pub const PRAGUE: Rules = Rules {
        fork: Fork::Prague,
        blob_target: 6,
        blob_max: 9,
        blob_fraction: 5_007_716,
        ..Rules::PARIS
    };
    pub const OSAKA: Rules = Rules {
        fork: Fork::Osaka,
        ..Rules::PRAGUE
    };
    pub const BPO1: Rules = Rules {
        fork: Fork::Osaka,
        blob_target: 10,
        blob_max: 15,
        blob_fraction: 8_346_193,
        ..Rules::PARIS
    };
    pub const BPO2: Rules = Rules {
        fork: Fork::Osaka,
        blob_target: 14,
        blob_max: 21,
        blob_fraction: 11_684_671,
        ..Rules::PARIS
    };
    pub const AMSTERDAM: Rules = Rules {
        fork: Fork::Amsterdam,
        ..Rules::BPO2
    };
    pub const BOGOTA: Rules = Rules {
        fork: Fork::Bogota,
        ..Rules::BPO2
    };
    pub const BOGOTA1: Rules = Rules {
        fork: Fork::Bogota1,
        ..Rules::BPO2
    };
    /// The same with EIP-8288. No network has this.
    pub const BOGOTA8288: Rules = Rules {
        fork: Fork::Bogota8288,
        ..Rules::BPO2
    };

    /// The version of Bogota in a network with this first state. It shows in the
    /// contracts for the keys of validators and builders. One of them is enough,
    /// since a network can create the other later.
    pub fn bogota_in(state: &mut State) -> Rules {
        let mut has = |contracts: [Address; 2]| {
            state.code_of(&contracts[0]) != EMPTY_CODE || state.code_of(&contracts[1]) != EMPTY_CODE
        };
        if has([VALIDATOR_KEYS_0, BUILDER_KEYS_0]) && !has([VALIDATOR_KEYS, BUILDER_KEYS]) {
            Rules::BOGOTA
        } else {
            Rules::BOGOTA1
        }
    }

    /// The price of one unit of blob gas.
    pub fn blob_base_fee(&self, excess_blob_gas: u64) -> U256 {
        if self.fork < Fork::Cancun {
            return u256::ZERO;
        }
        exponential(excess_blob_gas, self.blob_fraction)
    }

    /// The excess blob gas of a block, from what its parent's header says.
    pub fn excess_blob_gas(&self, excess: u64, used: u64, base_fee: &U256) -> u64 {
        let total = excess.saturating_add(used);
        let target = self.blob_target * BLOB_GAS;
        if total < target {
            return 0;
        }
        if self.fork >= Fork::Osaka {
            // EIP-7918 stops the price from falling below a share of what
            // execution costs.
            let execution = base_fee.wrapping_mul(&U256::from_u64(BLOB_BASE_COST));
            let blob = self
                .blob_base_fee(excess)
                .wrapping_mul(&U256::from_u64(BLOB_GAS));
            if execution > blob {
                // `used` may be any number, if the parent was never checked.
                let room = (self.blob_max - self.blob_target) as u128;
                let share = used as u128 * room / self.blob_max as u128;
                return excess.saturating_add(share as u64);
            }
        }
        total - target
    }
}

/// `e ** (numerator / denominator)`, rounded down along the way as in
/// EIP-4844. Past 256 bits it gives the largest number.
fn exponential(numerator: u64, denominator: u64) -> U256 {
    let numerator = U256::from_u64(numerator);
    let fraction = U256::from_u64(denominator);
    let mut sum = u256::ZERO;
    let mut term = fraction;
    let mut i = 1u64;
    while !term.is_zero() {
        sum = match sum.checked_add(&term) {
            Some(sum) => sum,
            None => return u256::MAX,
        };
        let product = match term.checked_mul(&numerator) {
            Some(product) => product,
            None => return u256::MAX,
        };
        term = product.div(&U256::from_u128(denominator as u128 * i as u128));
        i += 1;
    }
    sum.div(&fraction)
}

/// Where mainnet's deposits to the consensus layer go.
pub const MAINNET_DEPOSIT_CONTRACT: Address = [
    0x00, 0x00, 0x00, 0x00, 0x21, 0x9a, 0xb5, 0x40, 0x35, 0x6c, 0xbb, 0x83, 0x9c, 0xbe, 0x05, 0x30,
    0x3d, 0x77, 0x05, 0xfa,
];

/// A network.
#[derive(Clone, Debug)]
pub struct Config {
    pub chain_id: u64,
    pub deposit_contract: Address,
    /// The rules from before the merge, each with the number of the first block
    /// that they apply to, from the oldest to the newest. There are none if the
    /// network has started with the merge.
    pub before_merge: Vec<(u64, Rules)>,
    /// How much work has to be in the chain for the merge.
    pub terminal_difficulty: U256,
    /// The block that takes the ether from the DAO, as on mainnet.
    pub dao_block: Option<u64>,
    /// Blocks that change no rules here, but that nodes name among the forks.
    pub other_blocks: Vec<u64>,
    /// The rules since the merge, each with the time of the first block that they
    /// apply to, from the oldest to the newest.
    pub forks: Vec<(u64, Rules)>,
    /// When a fork starts that isn't supported, if that is known.
    pub end: Option<u64>,
}

impl Config {
    /// Whether blocks can leave out signatures at some time (EIP-8288).
    pub fn has_combined_proofs(&self) -> bool {
        self.forks
            .iter()
            .any(|(_, rules)| rules.fork >= Fork::Bogota8288)
    }

    pub fn mainnet() -> Config {
        Config {
            chain_id: 1,
            deposit_contract: MAINNET_DEPOSIT_CONTRACT,
            before_merge: vec![
                (0, Rules::FRONTIER),
                (1_150_000, Rules::HOMESTEAD),
                (2_463_000, Rules::TANGERINE),
                (2_675_000, Rules::SPURIOUS),
                (4_370_000, Rules::BYZANTIUM),
                // Constantinople never ran there without Petersburg.
                (7_280_000, Rules::PETERSBURG),
                (9_069_000, Rules::ISTANBUL),
                (9_200_000, Rules::MUIR_GLACIER),
                (12_244_000, Rules::BERLIN),
                (12_965_000, Rules::LONDON),
                (13_773_000, Rules::ARROW_GLACIER),
                (15_050_000, Rules::GRAY_GLACIER),
            ],
            terminal_difficulty: U256::from_u128(58_750_000_000_000_000_000_000),
            dao_block: Some(1_920_000),
            other_blocks: Vec::new(),
            forks: vec![
                (1_663_224_179, Rules::PARIS),
                (1_681_338_455, Rules::SHANGHAI),
                (1_710_338_135, Rules::CANCUN),
                (1_746_612_311, Rules::PRAGUE),
                (1_764_798_551, Rules::OSAKA),
                (1_765_290_071, Rules::BPO1),
                (1_767_747_671, Rules::BPO2),
                (1_800_974_423, Rules::AMSTERDAM),
            ],
            end: None,
        }
    }

    /// The rules for a header. One with a difficulty is from before the merge, in
    /// a network that has had one. Forks from Shanghai on only go by the time, also
    /// for a first block with a difficulty.
    pub fn rules_of(&self, number: u64, timestamp: u64, difficulty: &U256) -> Option<Rules> {
        let by_time = self.rules_at(timestamp);
        let is_later = match &by_time {
            Some(rules) => rules.fork >= Fork::Shanghai,
            None => false,
        };
        if self.before_merge.is_empty() || difficulty.is_zero() || is_later {
            return by_time;
        }
        let mut found = None;
        for (start, rules) in &self.before_merge {
            if *start <= number {
                found = Some(*rules);
            }
        }
        found
    }

    /// Whether this is the first block of London, whose parent has no base fee.
    pub fn starts_london(&self, number: u64) -> bool {
        for (start, rules) in &self.before_merge {
            if rules.fork >= Fork::London {
                return *start == number;
            }
        }
        false
    }

    /// The rules at a time, unless it is before the merge or in a fork that
    /// isn't supported.
    pub fn rules_at(&self, timestamp: u64) -> Option<Rules> {
        if let Some(end) = self.end {
            if timestamp >= end {
                return None;
            }
        }
        let mut found = None;
        for (start, rules) in &self.forks {
            if *start <= timestamp {
                found = Some(*rules);
            }
        }
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blob_gas_may_be_any_number() {
        let most = u64::MAX;
        assert_eq!(Rules::BPO2.excess_blob_gas(most, most, &u256::MAX), most);
        // Of 18 blobs, a third counts if the price of blobs is too low, or else
        // the 4 over the target.
        let used = 18 * BLOB_GAS;
        let price = U256::from_u64(1_000_000_000);
        assert_eq!(Rules::BPO2.excess_blob_gas(0, used, &price), 6 * BLOB_GAS);
        assert_eq!(
            Rules::BPO2.excess_blob_gas(0, used, &u256::ONE),
            4 * BLOB_GAS
        );
        assert_eq!(Rules::BPO2.excess_blob_gas(0, most, &price), most / 3);
    }
}
