// What blocks have from before the merge: uncles, which are called ommers here,
// the ether for those who found the blocks, and the work in the chain. The proofs
// of that work aren't checked, so that a chain from before the merge must come
// from someone to trust, or be one that ends in a known block.

use evm::{Address, Fork, Hash, State, Unknown};
use rlp::Reader;
use u256::U256;

use crate::config::{Config, Rules};
use crate::error::Error;
use crate::header::Header;

/// How many ommers a block can have.
const MAX_OMMERS: usize = 2;
/// How much older than the block an ommer can be.
pub const MAX_AGE: u64 = 6;
const GWEI: u64 = 1_000_000_000;

/// A valid header of a block that isn't in the chain.
#[derive(Clone, Copy, Debug)]
pub struct Ommer {
    hash: Hash,
    number: u64,
    coinbase: Address,
}

/// What a block before the merge has to know about those before it.
#[derive(Clone, Debug, Default)]
pub struct Past {
    /// The sum of all difficulties so far, unless that isn't known.
    work: Option<U256>,
    /// The last blocks from before the merge, from the newest on, with the hashes
    /// of their ommers.
    recent: Vec<(Header, Vec<Hash>)>,
}

impl Past {
    /// For a chain whose first block has this header.
    pub fn starting_with(header: &Header) -> Past {
        let mut past = Past {
            work: Some(u256::ZERO),
            recent: Vec::new(),
        };
        past.add(header, &[]);
        past
    }

    /// From the sum of all difficulties, and the last blocks, from the newest on,
    /// with the hashes of their ommers.
    pub fn of(work: U256, recent: Vec<(Header, Vec<Hash>)>) -> Past {
        Past {
            work: Some(work),
            recent,
        }
    }

    /// Adds the next block.
    pub fn add(&mut self, header: &Header, ommers: &[Ommer]) {
        if let Some(work) = &self.work {
            self.work = work.checked_add(&header.difficulty);
        }
        if header.difficulty.is_zero() {
            self.recent.clear();
            return;
        }
        let mut hashes = Vec::new();
        for ommer in ommers {
            hashes.push(ommer.hash);
        }
        self.recent.insert(0, (header.clone(), hashes));
        self.recent.truncate(MAX_AGE as usize + 1);
    }

    /// Adds the header of the block before the ones that are known.
    pub fn add_older(&mut self, header: &Header) {
        if self.recent.len() <= MAX_AGE as usize && !header.difficulty.is_zero() {
            self.recent.push((header.clone(), Vec::new()));
        }
    }

    /// Checks that a block with these rules can come after `parent`: the first one
    /// since the merge comes as soon as there is enough work.
    pub fn check_merge(
        &self,
        config: &Config,
        parent: &Header,
        rules: &Rules,
    ) -> Result<(), Error> {
        let has_merged = match &self.work {
            Some(work) => parent.difficulty.is_zero() || *work >= config.terminal_difficulty,
            None if parent.difficulty.is_zero() => true,
            None => return Ok(()),
        };
        if has_merged != (rules.fork >= Fork::Paris) {
            return Err(Error::Merge);
        }
        Ok(())
    }

    fn find(&self, hash: &Hash) -> Option<&Header> {
        for (header, _) in &self.recent {
            if header.hash == *hash {
                return Some(header);
            }
        }
        None
    }

    /// Whether a block with this hash is in the chain, or is an ommer of one.
    fn has(&self, hash: &Hash) -> bool {
        for (header, ommers) in &self.recent {
            if header.hash == *hash || ommers.contains(hash) {
                return true;
            }
        }
        false
    }
}

/// Checks the ommers of a block, and returns them.
pub fn check_ommers(
    config: &Config,
    block: &Header,
    past: &Past,
    raw: &[u8],
) -> Result<Vec<Ommer>, Error> {
    let mut out: Vec<Ommer> = Vec::new();
    let mut items = Reader::of_list(raw)?;
    while !items.is_empty() {
        if out.len() == MAX_OMMERS {
            return Err(Error::Ommers);
        }
        let (header, rules) = Header::decode(items.raw()?, config)?;
        let is_recent = header.number < block.number && block.number - header.number <= MAX_AGE;
        if !is_recent || rules.fork >= Fork::Paris || past.has(&header.hash) {
            return Err(Error::Ommers);
        }
        for other in &out {
            if other.hash == header.hash {
                return Err(Error::Ommers);
            }
        }
        // A child of the block's own parent would be no older than the block.
        let parent = match past.find(&header.parent_hash) {
            Some(parent) => parent,
            None => return Err(no_parent(past, &header)),
        };
        header.validate(parent, config, &rules)?;
        out.push(Ommer {
            hash: header.hash,
            number: header.number,
            coinbase: header.coinbase,
        });
    }
    Ok(out)
}

/// Why the parent of an ommer isn't there.
fn no_parent(past: &Past, ommer: &Header) -> Error {
    if past.work.is_none() {
        if let Some((oldest, _)) = past.recent.last() {
            if oldest.number >= ommer.number {
                return Error::Unknown(Unknown::BlockHash(ommer.number.saturating_sub(1)));
            }
        }
    }
    Error::Ommers
}

/// Creates the ether for who found the block and its ommers.
pub fn pay_miners(state: &mut State, fork: Fork, block: &Header, ommers: &[Ommer]) {
    let ether = if fork < Fork::Byzantium {
        5
    } else if fork < Fork::Constantinople {
        3
    } else {
        2
    };
    let reward = ether * GWEI * GWEI;
    let own = reward + ommers.len() as u64 * (reward / 32);
    state.add_balance(&block.coinbase, &U256::from_u64(own));
    for ommer in ommers {
        // Less for each block that it is older.
        let share = 8 - (block.number - ommer.number);
        state.add_balance(&ommer.coinbase, &U256::from_u64(reward / 8 * share));
    }
}
