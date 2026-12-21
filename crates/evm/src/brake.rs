// Stopping calls that only somebody's question needs, as soon as there is something more
// important to do, transactions that would take too long for a block of this node's own, and
// those that only run ahead of their block.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// Why calls were stopped.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Stop {
    /// Somebody more important waits for the state.
    Waiting,
    /// They took too long.
    Time,
}

/// How much gas the slowest of the precompiled contracts use in a microsecond, on one
/// thread of a slow machine.
const SLOWEST: u64 = 3;
/// How much gas a precompiled contract may use in a transaction that runs ahead: at most 0.2
/// seconds of the slowest.
const ROOM_AHEAD: u64 = 600_000;

#[derive(Clone, Debug)]
pub struct Brake {
    /// How many wait for the state.
    waiting: Arc<AtomicUsize>,
    start: Instant,
    most: Duration,
    checks: u32,
    /// Whether to stop before a precompiled contract that may take longer than there is
    /// time.
    is_careful: bool,
    /// Whether the transaction only runs ahead of its block, so that nobody uses what it does.
    is_ahead: bool,
    /// Once this is set, all calls fail.
    pub stop: Option<Stop>,
}

impl Brake {
    pub fn new(waiting: Arc<AtomicUsize>, most: Duration) -> Brake {
        Brake {
            waiting,
            start: Instant::now(),
            most,
            checks: 0,
            is_careful: false,
            is_ahead: false,
            stop: None,
        }
    }

    /// For a transaction that has to end in time, even if it calls precompiled contracts,
    /// which nothing can stop once they run.
    pub fn careful(waiting: Arc<AtomicUsize>, most: Duration) -> Brake {
        Brake {
            is_careful: true,
            ..Brake::new(waiting, most)
        }
    }

    /// For a transaction that runs ahead of its block. It ends as soon as `is_over` isn't 0.
    pub fn ahead(is_over: Arc<AtomicUsize>, most: Duration) -> Brake {
        Brake {
            is_ahead: true,
            ..Brake::new(is_over, most)
        }
    }

    /// Whether not even the state needs to be read any more. A contract can read a lot of it
    /// without a jump or a call.
    pub(crate) fn ends_reads(&self) -> bool {
        self.is_ahead && self.waiting.load(Ordering::Relaxed) > 0
    }

    /// How much gas a precompiled contract may use.
    pub fn room(&self) -> u64 {
        if self.is_ahead {
            return ROOM_AHEAD;
        }
        if !self.is_careful {
            return u64::MAX;
        }
        let left = self.most.saturating_sub(self.start.elapsed());
        (left.as_micros() as u64).saturating_mul(SLOWEST)
    }

    /// Whether to stop now. Every loop of a contract asks this each time, so it looks at
    /// the clock only now and then.
    pub fn is_on(&mut self) -> bool {
        if self.stop.is_none() {
            if self.waiting.load(Ordering::Relaxed) > 0 {
                self.stop = Some(Stop::Waiting);
            } else if self.checks.is_multiple_of(256) && self.start.elapsed() >= self.most {
                self.stop = Some(Stop::Time);
            }
            self.checks = self.checks.wrapping_add(1);
        }
        self.stop.is_some()
    }
}
