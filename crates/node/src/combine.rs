// One proof for the signatures of a block that this node makes (EIP-8288). Making it takes
// seconds, so it happens beside the node, and the block has its signatures until then.

use aggregate::{Combined, combine, proves};
use chain::Built;
use evm::{Hash, Signed};

use crate::node::Node;

/// Going on from an older proof takes as long as about so many new signatures.
const WORTH_AN_OLDER: usize = 40;
/// Up to so many signatures, a proof of half the size is worth the time.
const MOST_FOR_SMALL: usize = 40;

/// Makes the proof for a block without the node, so that others can use that meanwhile.
pub struct Combiner {
    pub(crate) id: [u8; 8],
    built: Built,
    older: Option<Combined>,
}

impl Combiner {
    /// The result has to go to `Node::end_combine`.
    pub fn run(&self) -> Result<Combined, String> {
        let mut signatures = self.built.signatures();
        let wanted: Vec<Signed> = signatures.iter().map(|(signed, _)| *signed).collect();
        let mut older = Vec::new();
        if let Some(combined) = &self.older {
            let has = |signed: &Signed| combined.all.binary_search(signed).is_ok();
            if wanted.iter().filter(|signed| has(signed)).count() >= WORTH_AN_OLDER {
                signatures.retain(|(signed, _)| !has(signed));
                older.push(combined.clone());
            }
        }
        let is_small = wanted.len() <= MOST_FOR_SMALL;
        match combine(&wanted, &older, &signatures, is_small) {
            // With a wrong proof, the block would be lost.
            Some(combined) if proves(&combined.proof, &combined.all) => Ok(combined),
            Some(_) => Err(String::from("the proof for a block's signatures is wrong")),
            None => Err(String::from("there is no proof for a block's signatures")),
        }
    }
}

/// What is known of the one proof for a block that somebody wants.
#[derive(Default)]
pub(crate) struct Combining {
    combined: Option<Combined>,
    /// The last block that somebody has begun to make a proof for.
    begun: Option<Hash>,
    /// The best block without the signatures that the proof is about.
    pub shorter: Option<Built>,
}

impl Combining {
    /// Takes the signatures out of the best block, if the proof is about ones that it has.
    pub fn shorten(&mut self, built: &Built) {
        self.shorter = match &self.combined {
            Some(combined) => built.leave_out(&combined.all, &combined.proof),
            None => None,
        };
    }
}

impl Node {
    /// If the newest block that is wanted has enough signatures without one proof for them,
    /// gives somebody what it takes to make that.
    pub fn start_combine(&mut self) -> Option<Combiner> {
        let least = self.combine_from?;
        let job = self.jobs.last_mut()?;
        let (built, _) = job.built.as_ref()?;
        let hash = built.header.hash;
        if job.is_fetched || job.parent != self.head || job.combining.begun == Some(hash) {
            return None;
        }
        let known = match &job.combining.shorter {
            Some(_) => job
                .combining
                .combined
                .as_ref()
                .map_or(0, |old| old.all.len()),
            None => 0,
        };
        job.combining.begun = Some(hash);
        if built.signatures().len() < known + std::cmp::max(least, 1) {
            return None;
        }
        Some(Combiner {
            id: job.id,
            built: built.clone(),
            older: job.combining.combined.clone(),
        })
    }

    /// Takes a proof for the signatures of a block, unless somebody has that block already.
    pub fn end_combine(&mut self, combiner: &Combiner, combined: Combined) {
        for job in &mut self.jobs {
            if job.id == combiner.id && !job.is_fetched {
                job.combining.combined = Some(combined);
                if let Some((built, _)) = &job.built {
                    job.combining.shorten(built);
                }
                return;
            }
        }
    }
}
