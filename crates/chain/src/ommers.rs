// What blocks have from before the merge: uncles, which are called ommers here,
// the ether for those who found the blocks, and the work in the chain. The proofs
// of that work aren't checked, so that a chain from before the merge must come
// from someone to trust, or be one that ends in a known block.

use evm::{Address, Fork, Hash, State, Unknown};
use rlp::Reader;
use trie::TrieError;
use u256::U256;

use crate::config::{Config, Rules};
use crate::error::Error;
use crate::header::{Header, NO_OMMERS};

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
    /// of their ommers, unless these aren't known.
    recent: Vec<(Header, Option<Vec<Hash>>)>,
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
    pub fn of(work: U256, blocks: Vec<(Header, Vec<Hash>)>) -> Past {
        let mut recent = Vec::with_capacity(blocks.len());
        for (header, ommers) in blocks {
            recent.push((header, Some(ommers)));
        }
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
        self.recent.insert(0, (header.clone(), Some(hashes)));
        self.recent.truncate(MAX_AGE as usize + 1);
    }

    /// Adds the header of the block before the ones that are known. It says whether the block
    /// has ommers, but not which.
    pub fn add_older(&mut self, header: &Header) {
        if self.recent.len() <= MAX_AGE as usize && !header.difficulty.is_zero() {
            let ommers = (header.ommers_hash == NO_OMMERS).then(Vec::new);
            self.recent.push((header.clone(), ommers));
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
        let found = self.recent.iter().find(|(header, _)| header.hash == *hash);
        found.map(|(header, _)| header)
    }

    /// Whether a block with this hash is in the chain, or is an ommer of one.
    fn has(&self, hash: &Hash) -> bool {
        for (header, ommers) in &self.recent {
            let is_ommer = ommers.as_ref().is_some_and(|ommers| ommers.contains(hash));
            if header.hash == *hash || is_ommer {
                return true;
            }
        }
        false
    }

    /// Fails if a block after one with this number has ommers and nobody knows which.
    fn check_known(&self, number: u64) -> Result<(), Error> {
        for (header, ommers) in &self.recent {
            if ommers.is_none() && header.number > number {
                let list = TrieError::Missing(header.ommers_hash);
                return Err(Error::Unknown(Unknown::Trie(list)));
            }
        }
        Ok(())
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
    // Each block may be an ommer of one only.
    for ommer in &out {
        past.check_known(ommer.number)?;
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

/// What somebody gets for having found a block or an ommer of one, in wei.
#[derive(Clone, Copy, Debug)]
pub struct Reward {
    pub to: Address,
    pub value: u64,
    pub is_for_ommer: bool,
}

/// The rewards for a block, the first one for the block itself. `ommers` are the encoded
/// headers. Since the merge there are none.
pub fn rewards(
    config: &Config,
    fork: Fork,
    block: &Header,
    ommers: &[Vec<u8>],
) -> Result<Vec<Reward>, Error> {
    if fork >= Fork::Paris {
        return Ok(Vec::new());
    }
    let mut found = Vec::with_capacity(ommers.len());
    for raw in ommers {
        let (header, _) = Header::decode(raw, config)?;
        found.push(Ommer {
            hash: header.hash,
            number: header.number,
            coinbase: header.coinbase,
        });
    }
    Ok(share_out(fork, block, &found))
}

fn share_out(fork: Fork, block: &Header, ommers: &[Ommer]) -> Vec<Reward> {
    let ether = if fork < Fork::Byzantium {
        5
    } else if fork < Fork::Constantinople {
        3
    } else {
        2
    };
    let reward = ether * GWEI * GWEI;
    let own = reward + ommers.len() as u64 * (reward / 32);
    let mut out = vec![Reward {
        to: block.coinbase,
        value: own,
        is_for_ommer: false,
    }];
    for ommer in ommers {
        // Less for each block that it is older.
        let share = 8 - (block.number - ommer.number);
        out.push(Reward {
            to: ommer.coinbase,
            value: reward / 8 * share,
            is_for_ommer: true,
        });
    }
    out
}

/// Creates the ether for who found the block and its ommers.
pub fn pay_miners(state: &mut State, fork: Fork, block: &Header, ommers: &[Ommer]) {
    for reward in share_out(fork, block, ommers) {
        state.add_balance(&reward.to, &U256::from_u64(reward.value));
    }
}
