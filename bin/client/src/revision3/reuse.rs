//! A Client is pinned to a single genesis, P13 guest and proof format.
//! Cache only verified statements. A parent's selection never survives a head change.
use super::*;
use std::sync::Arc;

type Root = [u8; 32];
const CHILDREN: usize = 16;
const MAX_INPUT: usize = TICKETS * LEAF;
struct Proof {
    receipt: Option<Arc<node::ProofReceipt>>,
    when: Instant,
    all: Vec<Signed>,
    bytes: Vec<u8>,
}
type Child = Arc<Proof>;

#[derive(Default)]
pub(super) struct Window {
    dirty: bool,
    ordered: bool,
    parent: Option<Root>,
    fork: Option<u32>,
    proofs: Vec<Child>,
    active: BTreeSet<Signed>,
    attempted: Vec<Signed>,
}

// Leave room for the recursive call and local verification. If a leaf
// used most of this round, return to the job queue before starting a join.
const JOIN_RESERVE: Duration = Duration::from_millis(1400);

impl Window {
    fn can_start_join(&mut self, remaining: Duration) -> bool {
        if self.ordered {
            return false;
        }
        if remaining < JOIN_RESERVE {
            self.dirty = true;
            return false;
        }
        true
    }
    fn remember(&mut self, child: Child) {
        self.proofs.retain(|old| old.all != child.all);
        // Bounded independently of the number of heads and TLS sessions.
        if self.proofs.len() == CHILDREN {
            self.proofs.remove(0);
        }
        self.proofs.push(child);
    }
    fn exact(&self, keys: &[Signed]) -> Option<Child> {
        self.proofs.iter().rev().find(|p| p.all == keys).cloned()
    }
}

// Read once per speculative batch, never on the builder path. An old or
// missing hint must not disable normal staging or affect a real order.
fn role(bytes: &[u8], parent: Root, height: u64, now: u64) -> Option<bool> {
    if bytes.len() != 53
        || &bytes[..4] != b"BLD1"
        || bytes[20..52] != parent
        || u64::from_le_bytes(bytes[4..12].try_into().ok()?) != height.checked_add(1)?
        || u64::from_le_bytes(bytes[12..20].try_into().ok()?) <= now
    {
        return None;
    }
    match bytes[52] {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}
fn hint(parent: Root, height: u64) -> Option<bool> {
    let dir = std::env::var_os("RATTLE_P13_DIR")?;
    let bytes = std::fs::read(std::path::PathBuf::from(dir).join("builder")).ok()?;
    let now = std::time::UNIX_EPOCH
        .elapsed()
        .ok()?
        .as_millis()
        .try_into()
        .ok()?;
    role(&bytes, parent, height, now)
}

fn blob(body: &mut Vec<u8>, value: &[u8]) {
    body.extend_from_slice(&(value.len() as u32).to_be_bytes());
    body.extend_from_slice(value);
}
fn statement(keys: &[Signed]) -> Vec<u8> {
    let mut data = Vec::with_capacity(keys.len() * 80);
    for key in keys {
        data.extend_from_slice(&key[40..]);
        data.extend_from_slice(&key[..40]);
    }
    data
}
fn checked(keys: Vec<Signed>, bytes: Vec<u8>) -> Result<Child> {
    let receipt = node::ProofReceipt::check(&bytes, &keys)
        .ok_or_else(|| Error::other("unverified P13 result"))?;
    Ok(Arc::new(Proof {
        receipt: Some(Arc::new(receipt)),
        when: Instant::now(),
        all: keys,
        bytes,
    }))
}
fn choose(
    keys: &[Signed],
    available: impl Iterator<Item = Child>,
) -> (Vec<Child>, BTreeSet<Signed>) {
    let mut remaining: BTreeSet<_> = keys.iter().copied().collect();
    let mut children = vec![];
    let mut budget = MAX_INPUT;
    let mut pool: Vec<_> = available.collect();
    while !remaining.is_empty() && children.len() < CHILDREN {
        // Prefer the largest new coverage, breaking ties by the smallest
        // full statement. Never relabel a superset as a proof of a subset.
        let best = pool
            .iter()
            .enumerate()
            .filter(|(_, p)| p.all.len() <= budget)
            .map(|(i, p)| {
                let n = p.all.iter().filter(|k| remaining.contains(*k)).count();
                (n, std::cmp::Reverse(p.all.len()), i)
            })
            .max();
        let Some((n, _, i)) = best else { break };
        if n == 0 {
            break;
        }
        let child = pool.swap_remove(i);
        for key in &child.all {
            remaining.remove(key);
        }
        budget -= child.all.len();
        children.push(child);
    }
    (children, remaining)
}

impl Session {
    fn join(&mut self, keys: Vec<Signed>, children: &[Child], end: Instant) -> Result<Child> {
        if keys.is_empty()
            || keys.len() > MAX_INPUT
            || !keys.windows(2).all(|w| w[0] < w[1])
            || !(1..=CHILDREN).contains(&children.len())
            || children.iter().map(|p| p.all.len()).sum::<usize>() > MAX_INPUT
        {
            return Err(Error::other("invalid recursive selection"));
        }
        let mut body = vec![];
        blob(&mut body, &statement(&keys));
        blob(&mut body, &[]); // No raw records. Each child supplies its own proof.
        for child in children {
            blob(&mut body, &statement(&child.all));
            blob(&mut body, &child.bytes);
        }
        let start = Instant::now();
        let (trees, proof) = self.call(b"AGG3", &body, chain::MOST_PROOF_SIZE, end)?;
        if trees == 0 {
            return Err(Error::other("no device work for recursive join"));
        }
        let result = checked(keys, proof)?;
        left(end)?;
        super::super::tell(&[format!(
            "JOIN13 claims={} children={} raw=0 trees={trees} ms={} bytes={} child_bytes={} source={} proof={}",
            result.all.len(),
            children.len(),
            start.elapsed().as_millis(),
            result.bytes.len(),
            children
                .iter()
                .map(|p| p.bytes.len().to_string())
                .collect::<Vec<_>>()
                .join(","),
            children
                .iter()
                .map(|p| json::to_hex(&hashes::keccak256(&p.bytes)))
                .collect::<Vec<_>>()
                .join(","),
            json::to_hex(&hashes::keccak256(&result.bytes)),
        )]);
        Ok(result)
    }
}

impl Client {
    pub(super) fn begin_order(&mut self, parent: Root) {
        self.receipt = None;
        // A failed PRE3 discarded the entire stream and its tickets.
        // A real order may open a fresh session immediately. Keep verified
        // leaf bytes, which are independent of a session's ticket table.
        if std::mem::take(&mut self.pool_retry) {
            self.retry = Instant::now();
        }
        if self.window.parent == Some(parent) {
            self.window.ordered = true;
            self.window.dirty = false;
        }
    }
    pub(crate) fn observe(&mut self, parent: Root, fork: u32) {
        if self.window.fork != Some(fork) {
            self.window = Window {
                fork: Some(fork),
                ..Window::default()
            };
            self.session = None;
        }
        if self.window.parent != Some(parent) {
            self.window.parent = Some(parent);
            self.window.active.clear();
            self.window.attempted.clear();
            self.window.ordered = false;
            self.window.dirty = false;
        }
    }

    pub(super) fn prove_fresh(&mut self, claims: &[Claim], end: Instant) -> Result<Vec<u8>> {
        let proof = self.leaf(claims, "builder", end)?;
        self.receipt = proof.receipt.clone();
        self.window.remember(proof.clone());
        Ok(proof.bytes.clone())
    }

    // Retrieve the selected leaf immediately. This prevents an idle stream
    // fold over earlier slots. Tickets remain local to the same TLS session.
    fn leaf(&mut self, claims: &[Claim], source: &str, end: Instant) -> Result<Child> {
        let (s, n) = self.upload(claims, source, end)?;
        let proof = s.select(claims, n, end)?;
        checked(claims.iter().map(|x| x.0).collect(), proof)
    }
    fn join(&mut self, keys: Vec<Signed>, children: &[Child], end: Instant) -> Result<Child> {
        if self.session.is_none() {
            if Instant::now() < self.retry {
                return Err(Error::other("reconnect backoff"));
            }
            self.session = Some(self.open(end)?);
        }
        self.session.as_mut().unwrap().join(keys, children, end)
    }
    fn prepare_round(&mut self, batch: Option<&[Claim]>) -> Result<()> {
        let end = Instant::now() + Duration::from_millis(2500);
        if let Some(batch) = batch {
            let w = &mut self.window;
            if w.active.len() + batch.len() > MAX_INPUT {
                return Ok(());
            }
            w.active.extend(batch.iter().map(|c| c.0));
            let fresh: Vec<_> = batch
                .iter()
                .filter(|(s, _)| !w.proofs.iter().any(|p| p.all.binary_search(s).is_ok()))
                .cloned()
                .collect();
            if !fresh.is_empty() {
                let leaf = self.leaf(&fresh, "pool", end)?;
                self.window.remember(leaf);
            }
        }
        let w = &self.window;
        let keys: Vec<_> = w.active.iter().copied().collect();
        if keys.is_empty() || keys == w.attempted || w.exact(&keys).is_some() {
            return Ok(());
        }
        let (children, missing) = choose(&keys, w.proofs.iter().cloned());
        if children.len() < 2
            || !missing.is_empty()
            || !self
                .window
                .can_start_join(end.saturating_duration_since(Instant::now()))
        {
            return Ok(());
        }
        self.window.attempted = keys.clone();
        let merged = self.join(keys, &children, end)?;
        self.window.remember(merged);
        Ok(())
    }
    pub(crate) fn advance(&mut self, batch: Option<&[Claim]>, height: u64) {
        if self.window.ordered
            || Instant::now() < self.retry
            || (batch.is_none() && !self.window.dirty)
        {
            return;
        }
        self.window.dirty = false;
        let Some(parent) = self.window.parent else {
            return;
        };
        let role = hint(parent, height);
        if let Some(batch) = batch {
            super::super::tell(&[format!(
                "PLAN13 parent={} slot={} claims={} role={}",
                json::to_hex(&parent),
                height.saturating_add(1),
                batch.len(),
                match role {
                    Some(true) => "own",
                    Some(false) => "foreign",
                    None => "unknown",
                }
            )]);
        }
        if role == Some(false) {
            return;
        }
        if let Err(err) = self.prepare_round(batch) {
            self.reset();
            self.pool_retry = true;
            super::super::tell(&[format!("PRE13 skipped: {err}")]);
        }
    }
    fn selected(&mut self, job: &Combiner) -> Result<Option<(Child, bool)>> {
        let w = &self.window;
        if w.parent != Some(job.parent()) {
            return Ok(None);
        }
        let target: Vec<_> = job.claims().iter().map(|x| x.0).collect();
        if let Some(c) = w.exact(&target) {
            self.window.remember(c.clone());
            return Ok(Some((c, true)));
        }
        let (mut children, missing) = choose(&target, w.proofs.iter().cloned());
        if children.is_empty()
            || children.len() + usize::from(!missing.is_empty()) > CHILDREN
            || children.iter().map(|p| p.all.len()).sum::<usize>() + missing.len() > MAX_INPUT
        {
            return Ok(None);
        }
        if !missing.is_empty() {
            let extra: Vec<_> = job
                .claims()
                .iter()
                .filter(|c| missing.contains(&c.0))
                .cloned()
                .collect();
            children.push(self.leaf(&extra, "builder", job.deadline())?);
        }
        let result = self.join(target, &children, job.deadline())?;
        self.window.remember(result.clone());
        Ok(Some((result, false)))
    }
    pub(super) fn reuse(&mut self, job: &Combiner) -> Result<Option<Vec<u8>>> {
        let Some((result, hit)) = self.selected(job)? else {
            return Ok(None);
        };
        left(job.deadline())?;
        super::super::tell(&[format!(
            "REUSE13 parent={} claims={} warm={} early={} lead_ms={} proof={}",
            json::to_hex(&job.parent()),
            result.all.len(),
            u8::from(hit),
            u8::from(result.when <= job.ordered()),
            job.ordered()
                .saturating_duration_since(result.when)
                .as_millis() as i64
                - result
                    .when
                    .saturating_duration_since(job.ordered())
                    .as_millis() as i64,
            json::to_hex(&hashes::keccak256(&result.bytes)),
        )]);
        self.receipt = result.receipt.clone();
        Ok(Some(result.bytes.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn child(keys: &[u8]) -> Child {
        Arc::new(Proof {
            when: Instant::now(),
            receipt: None,
            all: keys.iter().map(|v| [*v; 80]).collect(),
            bytes: vec![1],
        })
    }
    #[test]
    fn hint_is_parent_slot_and_time_scoped() {
        let mut data = [
            &b"BLD1"[..],
            &10u64.to_le_bytes(),
            &1200u64.to_le_bytes(),
            &[7; 32],
            &[0],
        ]
        .concat();
        assert_eq!(role(&data, [7; 32], 9, 1199), Some(false));
        assert_eq!(role(&data, [7; 32], 9, 1200), None);
        assert_eq!(role(&data, [8; 32], 9, 1199), None);
        assert_eq!(role(&data, [7; 32], 10, 1199), None);
        data[52] = 1;
        assert_eq!(role(&data, [7; 32], 9, 1199), Some(true));
        data[52] = 2;
        assert_eq!(role(&data, [7; 32], 9, 1199), None);
        assert_eq!(role(&data[..52], [7; 32], 9, 1199), None);
    }
    #[test]
    fn covering_a_subset_preserves_the_full_child_statement() {
        let a = child(&[1, 2, 3]);
        let b = child(&[2, 3]);
        let (picked, missing) = choose(&[[2; 80], [4; 80]], [a.clone(), b].into_iter());
        assert_eq!(picked.len(), 1);
        assert_eq!(picked[0].all, vec![[2; 80], [3; 80]]);
        assert_eq!(missing, BTreeSet::from([[4; 80]]));
    }
    #[test]
    fn parent_changes_drop_selection_and_keep_only_same_fork_proofs() {
        let mut c = Client::new(String::new(), [0; 32], 2);
        c.observe([1; 32], 1);
        let proof = child(&[1, 2]);
        c.window.remember(proof.clone());
        c.window.active.insert([1; 80]);
        c.observe([2; 32], 1);
        assert!(c.window.active.is_empty());
        assert!(c.window.exact(&[[1; 80]]).is_none());
        assert!(Arc::ptr_eq(&c.window.exact(&proof.all).unwrap(), &proof));
        c.observe([2; 32], 2);
        assert!(c.window.proofs.is_empty());
        assert!(checked(vec![[1; 80]], vec![]).is_err());
    }
    #[test]
    fn bounded_cache_refreshes_exact_hits() {
        let mut w = Window::default();
        for i in 0..CHILDREN {
            w.remember(child(&[i as u8]));
        }
        w.remember(child(&[0]));
        w.remember(child(&[255]));
        assert!(w.exact(&[[0; 80]]).is_some());
        assert!(w.exact(&[[1; 80]]).is_none());
        assert_eq!(w.proofs.len(), CHILDREN);
    }
    #[test]
    fn tight_tail_returns_to_builder_and_keeps_verified_leaves() {
        let mut c = Client::new(String::new(), [0; 32], 2);
        c.observe([1; 32], 1);
        c.window.remember(child(&[1, 2]));
        assert!(!c.window.can_start_join(Duration::from_millis(863)));
        assert!(c.window.dirty);
        assert!(c.window.can_start_join(JOIN_RESERVE));
        c.reset();
        c.pool_retry = true;
        assert!(c.retry > Instant::now());
        c.begin_order([1; 32]);
        assert!(c.retry <= Instant::now() && c.session.is_none());
        assert!(!c.window.dirty && c.window.ordered);
        assert_eq!(c.window.proofs.len(), 1);
        c.reset();
        c.begin_order([1; 32]);
        assert!(c.retry > Instant::now());
        assert!(!c.window.can_start_join(Duration::from_secs(3)));
        c.observe([2; 32], 1);
        assert!(!c.window.ordered && c.window.active.is_empty());
    }

    #[test]
    fn final_join_is_not_repeated_by_pool() {
        let mut c = Client::new(String::new(), [0; 32], 2);
        c.observe([1; 32], 1);
        c.begin_order([1; 32]);
        let proof = child(&[1, 2]);
        c.window.remember(proof.clone());
        c.window.dirty = true;
        c.advance(Some(&[([3; 80], vec![])]), 1);
        assert!(c.window.active.is_empty());
        assert!(Arc::ptr_eq(&c.window.exact(&proof.all).unwrap(), &proof));
        assert!(c.connecting.is_none());
    }

    #[test]
    fn native_input_is_key_then_message() {
        let mut key = [1; 80];
        key[40..].fill(2);
        let bytes = statement(&[key]);
        assert_eq!(bytes[..40], [2; 40]);
        assert_eq!(bytes[40..], [1; 40]);
    }
}

#[cfg(test)]
impl Client {
    // Real Revision 3 interop. Both leaves must survive closing their
    // original session. Select only a subset of each complete child.
    pub(super) fn check_recursive_inputs(&mut self, claims: &[Claim], end: Instant) {
        self.observe([1; 32], 1);
        let mut a = self.leaf(&claims[..16], "test", end).unwrap();
        self.window.remember(a.clone());
        self.session = None;
        self.observe([2; 32], 1);
        self.prepare_round(Some(&claims[..16])).unwrap();
        assert!(
            self.session.is_none(),
            "a cache hit must not create a session"
        );
        assert!(Arc::ptr_eq(&self.window.exact(&a.all).unwrap(), &a));
        assert!(self.window.exact(&a.all[1..]).is_none());
        self.observe([2; 32], 2);
        assert!(self.window.exact(&a.all).is_none());
        println!(
            "Verified exact P13 cache hit after parent and session change, fork change cleared cache"
        );
        let b = self.leaf(&claims[16..72], "test", end).unwrap();
        let keys: Vec<_> = claims[3..68].iter().map(|c| c.0).collect();
        self.session = None;
        let result = self
            .join(keys.clone(), &[a.clone(), b.clone()], end)
            .unwrap();
        assert_eq!(result.all, keys);
        assert!(!aggregate::verify(
            &chain::BLOCK_VERIFIER,
            &result.bytes,
            &keys[1..]
        ));
        Arc::get_mut(&mut a).unwrap().bytes[0] ^= 1;
        assert!(self.join(keys, &[a, b], end).is_err());
        println!("P13 session rotation and two-child subset verified, changed child rejected");
    }
}
