// What the EVM can see of the block and the transaction.

use u256::U256;

use crate::{Address, Hash, Unknown};

/// The rules in force, from the oldest to the newest.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Fork {
    Frontier,
    Homestead,
    /// EIP-150, also called Tangerine Whistle.
    Tangerine,
    /// EIP-155, 160, 161 and 170, also called Spurious Dragon.
    Spurious,
    Byzantium,
    Constantinople,
    Petersburg,
    Istanbul,
    Berlin,
    London,
    /// The merge.
    Paris,
    Shanghai,
    Cancun,
    Prague,
    Osaka,
    Amsterdam,
    /// As on the test network hegota-devnet-0. This fork isn't final yet, and
    /// each test network has its own version of it.
    Bogota,
    /// As on hegota-devnet-1.
    Bogota1,
    /// Frame transactions have a 9,000 gas base, with no block aggregation.
    Bogota9000,
    /// The same with EIP-8288, by which a block can have one proof for many signatures.
    /// No network has this. It is an experiment.
    Bogota8288,
    /// Protocol 13 aggregation and the 9,000 gas frame base.
    Bogota8288V2,
}

#[derive(Clone, Debug)]
pub struct Block {
    pub chain_id: u64,
    pub number: u64,
    pub timestamp: u64,
    pub coinbase: Address,
    pub gas_limit: u64,
    pub base_fee: U256,
    /// Before the merge, the difficulty.
    pub prev_randao: Hash,
    pub blob_base_fee: U256,
    /// The number of the consensus layer's slot, since Amsterdam.
    pub slot_number: u64,
    /// Hashes of earlier blocks, with their numbers.
    pub hashes: Vec<(u64, Hash)>,
    /// Whether these are all that there are, so that any other hash is zero. If
    /// not, the block can't run without them.
    pub has_all_hashes: bool,
}

impl Block {
    /// The number if it is one of the last 256 blocks'.
    pub fn in_reach(&self, number: &U256) -> Option<u64> {
        match number.to_u64() {
            Some(number) if number < self.number && self.number - number <= 256 => Some(number),
            _ => None,
        }
    }

    /// The hash of one of the last 256 blocks, or zero for any other block.
    pub fn hash_of(&self, number: &U256) -> Result<U256, Unknown> {
        let number = match self.in_reach(number) {
            Some(number) => number,
            None => return Ok(u256::ZERO),
        };
        for (known, hash) in &self.hashes {
            if *known == number {
                return Ok(U256::from_be_slice(hash));
            }
        }
        if self.has_all_hashes {
            return Ok(u256::ZERO);
        }
        Err(Unknown::BlockHash(number))
    }
}

#[derive(Clone, Debug)]
pub struct Transaction {
    pub origin: Address,
    pub gas_price: U256,
    pub blob_hashes: Vec<Hash>,
}
