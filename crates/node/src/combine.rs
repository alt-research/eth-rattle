// One proof for the signatures of a block that this node makes (EIP-8288). Making it takes
// seconds, so it happens beside the node, and the block has its signatures until then.

use aggregate::{Combined, SIGNATURE, combine_at_rate, verify};
use chain::Built;
use evm::{Fork, Hash, Signed};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use crate::node::Node;

/// Going on from an older proof takes as long as about so many new signatures.
const WORTH_AN_OLDER: usize = 40;
/// Below this estimate, even a compact protocol 13 proof rarely saves space.
/// Only a local scheduling heuristic. Import never uses this limit.
const MIN_SAVINGS_BEFORE_PROOF: usize = 150_000;
/// Small batches need compact proofs to break even. Larger batches use the
/// same tradeoff as Ethereum.LeanPq 0.26.0's AggregateOnly.
const MOST_FOR_SMALL: usize = 40;

/// Convert the payload timestamp once, then use monotonic elapsed time. Engine
/// has no getPayload deadline. Historical replay has no live slot clock.
pub(crate) fn window(timestamp: u64, now: Duration) -> Duration {
    let target = Duration::from_secs(timestamp);
    if now.saturating_sub(target) > Duration::from_secs(24) {
        return Duration::from_secs(8);
    }
    target.saturating_sub(now).min(Duration::from_secs(24))
}

/// Cold estimates from local protocol 13 measurements, scaled by recent
/// completed work (including work that finished after getPayload).
#[derive(Default)]
pub(crate) struct Timing {
    scale: Option<u64>,
    last_sample: Option<Instant>,
    missed_probes: u32,
}

impl Timing {
    fn observe(&mut self, expected: u64, took: u64) {
        self.last_sample = Some(Instant::now());
        let sample = (took.saturating_mul(1000) / expected.max(1)).clamp(250, 8000);
        self.scale = Some(match self.scale {
            Some(old) => (old * 3 + sample) / 4,
            None => sample,
        });
    }

    /// An overestimate can otherwise prevent all future measurements. Once
    /// stale, try one job that fits the cold model, with the inline payload
    /// already available. Back off on machines that remain too slow.
    fn schedule(
        &mut self,
        claims: usize,
        work: usize,
        saved: usize,
        ms: u64,
    ) -> Option<(usize, u64, bool)> {
        if let Some((rate, cost)) = self.choose(claims, work, saved, ms) {
            return Some((rate, cost, false));
        }
        let retry_after = Duration::from_secs(60 << self.missed_probes.min(4));
        if self.last_sample?.elapsed() < retry_after {
            return None;
        }
        let (rate, cost) = Self::default().choose(claims, work, saved, ms)?;
        // Reserve the next retry even if proof generation fails.
        self.last_sample = Some(Instant::now());
        self.missed_probes = (self.missed_probes + 1).min(4);
        Some((rate, cost, true))
    }

    fn finish(&mut self, expected: u64, took: u64, budget: u64, probe: bool) {
        if took.saturating_add(250) <= budget {
            self.missed_probes = 0;
            if probe {
                self.scale = None;
            }
        }
        self.observe(expected, took);
    }

    /// Reserve time to verify and assemble. A short deadline may justify
    /// rate 1 only when the estimated savings pay for that larger proof.
    fn choose(&self, claims: usize, work: usize, saved: usize, ms: u64) -> Option<(usize, u64)> {
        let base = 900 + 50 * work as u64;
        let fits = |cost: u64| cost * self.scale.unwrap_or(1000) / 1000 + 250 <= ms;
        if claims <= MOST_FOR_SMALL && fits(base * 18 / 10) {
            return Some((4, base * 18 / 10));
        }
        if saved >= 200_000 && fits(base) {
            return Some((2, base));
        }
        if saved >= 320_000 && fits(base * 9 / 10) {
            return Some((1, base * 9 / 10));
        }
        None
    }
}

/// A local verification, never read from the wire. Keep the exact ordered
/// claims and proof immutable so a provider cannot substitute either one.
pub struct ProofReceipt {
    claims: Vec<Signed>,
    bytes: Vec<u8>,
}

impl ProofReceipt {
    pub fn check(bytes: &[u8], claims: &[Signed]) -> Option<Self> {
        if bytes.is_empty()
            || bytes.len() > chain::MOST_PROOF_SIZE
            || !verify(&chain::BLOCK_VERIFIER, bytes, claims)
        {
            return None;
        }
        Some(Self {
            claims: claims.to_vec(),
            bytes: bytes.to_vec(),
        })
    }
    fn matches(&self, bytes: &[u8], claims: &[Signed]) -> bool {
        self.bytes == bytes && self.claims == claims
    }
}

#[test]
fn receipt_requires_the_exact_ordered_statement_and_proof() {
    let claims = [[1; 80], [2; 80]];
    let r = ProofReceipt {
        claims: claims.to_vec(),
        bytes: vec![9],
    };
    assert!(r.matches(&[9], &claims));
    assert!(!r.matches(&[0], &claims));
    assert!(!r.matches(&[9], &[claims[1], claims[0]]));
    assert!(!r.matches(&[9], &claims[..1]));
    assert!(ProofReceipt::check(&[], &claims).is_none());
    assert!(ProofReceipt::check(&[9], &claims).is_none());
}

/// Provers only supply bytes. The node determines the exact claims and checks
/// the proof before it can replace any inline signatures.
pub trait ProofProvider {
    fn prove(&mut self, job: &Combiner) -> Result<Vec<u8>, String>;
    fn receipt(&self) -> Option<&ProofReceipt> {
        None
    }
}

pub struct LocalProofProvider;

// Bound speculative work independently of the transaction pool. A dropped
// entry can still be submitted when selected by a builder.
#[derive(Default)]
pub(crate) struct Staging {
    entries: BTreeMap<Signed, Vec<u8>>,
    first: Option<Instant>,
    last_new: Option<Instant>,
}

impl Staging {
    pub fn accept(&mut self, offer: &crate::Offer) {
        if offer.fork < Fork::Bogota8288 {
            return;
        }
        let Some(inner) = &offer.transaction.frames else {
            return;
        };
        for frame in &inner.frames {
            if self.entries.len() >= 512 {
                break;
            }
            if let (Some(signed), Some(start)) = (
                inner.signed_by(offer.fork, frame),
                evm::claim_size(offer.fork, &frame.data),
            ) {
                if frame.data.len() == start + SIGNATURE
                    && let std::collections::btree_map::Entry::Vacant(entry) =
                        self.entries.entry(signed)
                {
                    entry.insert(frame.data[start..].to_vec());
                    let now = Instant::now();
                    self.first.get_or_insert(now);
                    self.last_new = Some(now);
                }
            }
        }
    }
    // Keep collecting while the RPC sender is active. Duplicates cannot
    // postpone a flush, and a steady stream still has a fixed deadline.
    fn ready(&self, now: Instant) -> bool {
        let Some(first) = self.first else {
            return false;
        };
        let age = now.saturating_duration_since(first);
        let quiet = now.saturating_duration_since(self.last_new.unwrap_or(first));
        // A large RPC burst can cross 450 ms just before its last
        // transactions. Let an active second half finish in the same
        // leaf rather than scheduling another leaf and recursive join.
        // A full leaf, a quiet gap or a real build still takes priority.
        let cap = if self.entries.len() >= 128 { 650 } else { 450 };
        self.entries.len() >= 256
            || age >= Duration::from_millis(cap)
            || (age >= Duration::from_millis(250) && quiet >= Duration::from_millis(50))
    }

    fn take(&mut self) -> Option<Vec<(Signed, Vec<u8>)>> {
        if !self.ready(Instant::now()) {
            return None;
        }
        let batch = (0..256).map_while(|_| self.entries.pop_first()).collect();
        if self.entries.is_empty() {
            self.first = None;
            self.last_new = None;
        }
        Some(batch)
    }
}

/// Makes the proof for a block without the node, so that others can use that meanwhile.
pub struct Combiner {
    ordered: Instant,
    parent: Hash,
    pub(crate) id: [u8; 8],
    target: Option<Hash>,
    signatures: Vec<(Signed, Vec<u8>)>,
    older: Option<Combined>,
    rate: usize,
    started: Instant,
    estimated: u64,
    budget: u64,
    probe: bool,
}

impl Combiner {
    pub fn ordered(&self) -> Instant {
        self.ordered
    }
    pub fn parent(&self) -> Hash {
        self.parent
    }
    pub fn description(&self) -> String {
        format!(
            "leanVM 13: {} claims, rate {}, budget {} ms, elapsed {} ms{}",
            self.signatures.len(),
            self.rate,
            self.budget,
            self.started.elapsed().as_millis(),
            if self.probe { " (retry)" } else { "" }
        )
    }

    /// The result has to go to `Node::end_combine`.
    pub fn run(&self) -> Result<Combined, String> {
        self.run_with(&mut LocalProofProvider)
    }
    pub fn claims(&self) -> &[(Signed, Vec<u8>)] {
        &self.signatures
    }
    pub fn deadline(&self) -> Instant {
        self.started + Duration::from_millis(self.budget.saturating_sub(250))
    }
    pub fn run_with(&self, provider: &mut dyn ProofProvider) -> Result<Combined, String> {
        let all: Vec<_> = self.signatures.iter().map(|(s, _)| *s).collect();
        let proof = provider.prove(self)?;
        if proof.is_empty()
            || proof.len() > chain::MOST_PROOF_SIZE
            || !(provider.receipt().is_some_and(|r| r.matches(&proof, &all))
                || verify(&chain::BLOCK_VERIFIER, &proof, &all))
        {
            return Err("the proof for a block's signatures is wrong".into());
        }
        Ok(Combined { all, proof })
    }
}

impl ProofProvider for LocalProofProvider {
    fn prove(&mut self, job: &Combiner) -> Result<Vec<u8>, String> {
        let wanted: Vec<Signed> = job.signatures.iter().map(|(signed, _)| *signed).collect();
        let fresh;
        let raw = if let Some(old) = &job.older {
            fresh = job
                .signatures
                .iter()
                .filter(|(s, _)| old.all.binary_search(s).is_err())
                .cloned()
                .collect::<Vec<_>>();
            &fresh
        } else {
            &job.signatures
        };
        combine_at_rate(&wanted, job.older.as_slice(), raw, job.rate)
            .filter(|c| c.all == wanted)
            .map(|c| c.proof)
            .ok_or_else(|| "there is no proof for a block's signatures".into())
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

/// The SSZ transaction offsets and fixed-size header commitments are unchanged.
fn payload_bytes(built: &Built) -> usize {
    built.transactions.iter().map(Vec::len).sum::<usize>() + built.combined_proof.len()
}

fn shorter(built: &Built, combined: &Combined) -> Option<Built> {
    let candidate = built.leave_out(&combined.all, &combined.proof)?;
    if payload_bytes(&candidate) < payload_bytes(built) {
        Some(candidate)
    } else {
        None
    }
}

impl Combining {
    /// Takes the signatures out of the best block, if the proof is about ones that it has.
    pub fn shorten(&mut self, built: &Built) {
        self.shorter = match &self.combined {
            Some(combined) => shorter(built, combined),
            None => None,
        };
    }
}

impl Node {
    /// Enable speculative disclosure of accepted signatures to a trusted prover.
    pub fn enable_staging(&mut self) {
        self.preproof = Some(Staging::default());
    }
    pub fn take_staged(&mut self) -> Option<Vec<(Signed, Vec<u8>)>> {
        self.preproof.as_mut()?.take()
    }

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
        let (signatures, frames) = built.signatures_and_count();
        if signatures.len() < known.saturating_add(least.max(1))
            || frames * (SIGNATURE - 4) < MIN_SAVINGS_BEFORE_PROOF
        {
            return None;
        }
        let mut work = signatures.len();
        let older = job.combining.combined.as_ref().filter(|old| {
            let shared = signatures
                .iter()
                .filter(|(s, _)| old.all.binary_search(s).is_ok())
                .count();
            if shared < WORTH_AN_OLDER {
                return false;
            }
            work = work - shared + WORTH_AN_OLDER;
            true
        });
        let budget = job
            .proof_window
            .saturating_sub(job.since.elapsed())
            .as_millis() as u64;
        let remote = self.preproof.is_some();
        let (rate, estimated, probe) = if remote {
            if budget <= 250 || signatures.len() > 8192 {
                return None;
            }
            (2, 0, false)
        } else {
            self.timing
                .schedule(signatures.len(), work, frames * (SIGNATURE - 4), budget)?
        };
        Some(Combiner {
            ordered: job.since,
            parent: job.parent,
            target: remote.then_some(hash),
            id: job.id,
            signatures,
            rate,
            estimated,
            budget,
            probe,
            started: Instant::now(),
            older: if remote { None } else { older.cloned() },
        })
    }

    /// Takes a proof for the signatures of a block, unless somebody has that block already.
    pub fn end_combine(&mut self, combiner: &Combiner, combined: Combined) -> Option<Hash> {
        if combiner.target.is_none() {
            self.timing.finish(
                combiner.estimated,
                combiner.started.elapsed().as_millis() as u64,
                combiner.budget,
                combiner.probe,
            );
        }
        for job in &mut self.jobs {
            if job.id == combiner.id && !job.is_fetched {
                // A newer build may have replaced transactions while we proved.
                // Keep an existing partial proof if it gives the smaller payload.
                if let Some((built, _)) = &job.built {
                    if let Some(target) = combiner.target {
                        if job.parent != self.head
                            || built.header.hash != target
                            || combiner.started.elapsed() >= Duration::from_millis(combiner.budget)
                        {
                            return None;
                        }
                    }
                    if let Some(candidate) = shorter(built, &combined) {
                        if let Some(old) = &job.combining.shorter {
                            if payload_bytes(old) <= payload_bytes(&candidate) {
                                return None;
                            }
                        }
                        job.combining.combined = Some(combined);
                        let hash = candidate.header.hash;
                        job.combining.shorter = Some(candidate);
                        return Some(hash);
                    }
                }
                return None;
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pool_batch_waits_for_a_quiet_gap_but_has_a_deadline() {
        let t = Instant::now();
        let at = |ms| t + Duration::from_millis(ms);
        let mut s = Staging {
            first: Some(t),
            last_new: Some(at(245)),
            ..Staging::default()
        };
        assert!(!s.ready(at(250)));
        assert!(s.ready(at(295)));
        s.last_new = Some(at(449));
        assert!(s.ready(at(450)));
        for i in 0..=255 {
            s.entries.insert([i; 80], Vec::new());
        }
        assert!(s.ready(t));
        assert_eq!(s.take().unwrap().len(), 256);
        assert!(!s.ready(at(1000)));
    }

    #[test]
    fn active_large_burst_gets_bounded_grace_for_the_tail() {
        let t = Instant::now();
        let at = |ms| t + Duration::from_millis(ms);
        let mut s = Staging {
            first: Some(t),
            last_new: Some(at(449)),
            ..Staging::default()
        };
        for i in 0..127 {
            s.entries.insert([i; 80], Vec::new());
        }
        assert!(s.ready(at(450)));
        for i in 127..196 {
            s.entries.insert([i; 80], Vec::new());
        }
        assert!(!s.ready(at(450)));
        s.last_new = Some(at(557));
        for i in 196..208 {
            s.entries.insert([i; 80], Vec::new());
        }
        assert!(!s.ready(at(606)));
        assert!(s.ready(at(607)));
        s.last_new = Some(at(649));
        assert!(!s.ready(at(649)));
        assert!(s.ready(at(650)));
        for i in 208..=255 {
            s.entries.insert([i; 80], Vec::new());
        }
        assert!(s.ready(at(649)));
    }
    #[test]
    fn stale_slow_sample_recovers_without_probing_every_slot() {
        let mut t = Timing::default();
        let schedule = |t: &mut Timing, ms| t.schedule(72, 72, 487440, ms);
        t.finish(4500, 13261, 5972, false);
        assert!(schedule(&mut t, 5972).is_none());
        t.last_sample = Some(Instant::now() - Duration::from_secs(61));
        assert!(schedule(&mut t, 1200).is_none());
        assert_eq!(schedule(&mut t, 5972), Some((2, 4500, true)));
        assert!(schedule(&mut t, 5972).is_none());
        t.finish(4500, 12600, 5972, true);
        t.last_sample = Some(Instant::now() - Duration::from_secs(90));
        assert!(schedule(&mut t, 5972).is_none());
        t.last_sample = Some(Instant::now() - Duration::from_secs(121));
        assert_eq!(schedule(&mut t, 4600), Some((1, 4050, true)));
        t.finish(4050, 4200, 4600, true);
        assert_eq!(schedule(&mut t, 5972), Some((2, 4500, false)));
        assert_eq!(t.missed_probes, 0);
    }

    #[test]
    fn live_deadline_and_offline_replay() {
        let now = Duration::from_millis(100_300);
        assert_eq!(window(106, now), Duration::from_millis(5700));
        assert!(window(100, now).is_zero());
        assert_eq!(window(1, now), Duration::from_secs(8));
        assert_eq!(window(1000, now), Duration::from_secs(24));
    }

    #[test]
    fn less_time_or_slower_proving_changes_the_choice() {
        let mut times = Timing::default();
        let rate = |times: &Timing, ms| times.choose(72, 72, 487440, ms).map(|x| x.0);
        assert_eq!(rate(&times, 6000), Some(2));
        assert_eq!(rate(&times, 4450), Some(1));
        assert_eq!(rate(&times, 4100), None);
        assert_eq!(times.choose(27, 27, 182736, 6000).unwrap().0, 4);
        assert!(times.choose(27, 27, 182736, 2700).is_none());
        times.observe(4500, 9000);
        assert_eq!(rate(&times, 6000), None);
        assert_eq!(rate(&times, 10000), Some(2));
        assert!(times.choose(72, 72, 487440, 6000).is_none());
        assert!(times.choose(72, 40, 487440, 6100).is_some());
    }
}
