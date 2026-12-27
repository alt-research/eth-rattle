// Running transactions that wait for a block before anybody knows which one takes them. Nobody
// uses what they do. But what they have read is in memory then, and so are the contracts that
// they call, so that a block with them doesn't wait for the disk.
//
// Nethermind and Reth do the same between two blocks.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use evm::{Block, Brake, Code, Fork, State};
use threads::processors;

use crate::ahead::Incoming;
use crate::block::{Attributes, Head, block_values};
use crate::config::{Config, Rules};
use crate::header::Header;
use crate::together::run_ahead;

/// How many threads do that. They mostly wait for the disk.
const MOST_THREADS: usize = 16;
/// How many milliseconds one transaction may take.
const MOST_TIME: u64 = 1000;

/// Transactions that are ready to run, each as if it came first in the next block.
pub struct Rehearsal {
    states: Vec<State>,
    block: Block,
    rules: Rules,
    transactions: Incoming,
    /// After so much gas, no other one begins.
    most_gas: u64,
    /// Not 0 once there is something better to do.
    is_over: Arc<AtomicUsize>,
}

/// What has come of that.
pub struct Rehearsed {
    /// The numbers of those that have run to their end, or can't run at all.
    pub done: Vec<usize>,
    /// How much gas they have used. One that had to stop counts with all that it could use.
    pub gas: u64,
    /// The codes that weren't in memory.
    pub codes: Vec<Arc<Code>>,
}

impl Head {
    /// Gets ready to run these on the state after this block, until they have used so much gas.
    /// It ends soon after `is_over` isn't 0 any more. There is nothing if that couldn't help.
    pub fn rehearse(
        &mut self,
        config: &Config,
        wanted: &Attributes,
        transactions: &[&[u8]],
        most_gas: u64,
        is_over: &Arc<AtomicUsize>,
    ) -> Result<Option<Rehearsal>, String> {
        let Some(rules) = config.rules_at(wanted.timestamp) else {
            return Ok(None);
        };
        // Before Byzantium, each transaction changes the tries, which the threads share.
        if transactions.is_empty() || rules.fork < Fork::Byzantium || !self.state.has_disk() {
            return Ok(None);
        }
        let Ok(header) = Header::after(&self.header, &rules, wanted) else {
            return Ok(None);
        };
        let most = std::cmp::min(processors().div_ceil(2), MOST_THREADS);
        let mut states = Vec::new();
        for _ in 0..std::cmp::min(most, transactions.len()) {
            states.push(self.state.share()?);
        }
        Ok(Some(Rehearsal {
            states,
            block: block_values(config, &header, &rules, &self.hashes),
            transactions: Incoming::new(transactions, rules.fork, u64::MAX, &self.seen),
            rules,
            most_gas,
            is_over: Arc::clone(is_over),
        }))
    }
}

impl Rehearsal {
    /// Runs them all, unless it is over before that or there is no gas left.
    pub fn run(mut self) -> Rehearsed {
        let states = std::mem::take(&mut self.states);
        let (next, gas) = (AtomicUsize::new(0), AtomicU64::new(0));
        let mut rehearsed = Rehearsed {
            done: Vec::new(),
            gas: 0,
            codes: Vec::new(),
        };
        let run = |mut own: State| {
            let mut done = Vec::new();
            loop {
                let index = next.fetch_add(1, Ordering::Relaxed);
                if index >= self.transactions.len()
                    || gas.load(Ordering::Relaxed) >= self.most_gas
                    || self.is_over.load(Ordering::Relaxed) > 0
                {
                    break;
                }
                if let Ok(transaction) = self.transactions.get(index) {
                    self.transactions.find_signers();
                    let most = Duration::from_millis(MOST_TIME);
                    let brake = Brake::ahead(Arc::clone(&self.is_over), most, false);
                    own.brake = Some(Box::new(brake));
                    let run = run_ahead(&mut own, &self.block, &self.rules, transaction, None);
                    let used = run.map_or(transaction.gas, |finished| finished.used.gas);
                    gas.fetch_add(used, Ordering::Relaxed);
                }
                if self.is_over.load(Ordering::Relaxed) > 0 {
                    break;
                }
                done.push(index);
            }
            (done, own.take_new_codes())
        };
        let parts = std::thread::scope(|scope| {
            let mut threads = Vec::with_capacity(self.states.len());
            for own in states {
                threads.push(scope.spawn(|| run(own)));
            }
            let mut parts = Vec::with_capacity(threads.len());
            for thread in threads {
                if let Ok(part) = thread.join() {
                    parts.push(part);
                }
            }
            parts
        });
        for (done, codes) in parts {
            rehearsed.done.extend(done);
            rehearsed.codes.extend(codes);
        }
        rehearsed.gas = gas.into_inner();
        rehearsed
    }
}
