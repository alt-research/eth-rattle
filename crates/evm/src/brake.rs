// Stopping calls that only somebody's question needs, as soon as there is something more
// important to do, transactions that would take too long for a block of this node's own, and
// those that only run ahead of their block.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::known::{Check, Known};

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
    /// Whether that may take proofs to be right that others still check, and which it has.
    trusts: bool,
    assumed: Vec<Arc<Check>>,
    /// The next transaction of the block, and which one this is, until the block has come to it.
    turn: Option<(Arc<AtomicUsize>, usize)>,
    /// Whether one of them is wrong. Then all calls fail, and what they did doesn't count.
    pub was_wrong: bool,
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
            trusts: false,
            assumed: Vec::new(),
            turn: None,
            was_wrong: false,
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
    /// With `trusts`, it can go on before it is known whether a proof is right. Then what it
    /// does counts only after `has_right_proofs`.
    pub fn ahead(is_over: Arc<AtomicUsize>, most: Duration, trusts: bool) -> Brake {
        Brake {
            is_ahead: true,
            trusts,
            ..Brake::new(is_over, most)
        }
    }

    /// The same for the transaction at a place in its block. `next` says to which one the block
    /// comes next.
    pub fn with_turn(self, next: Arc<AtomicUsize>, index: usize) -> Brake {
        Brake {
            turn: Some((next, index)),
            ..self
        }
    }

    /// Whether the block has come to this transaction since somebody last asked. Then all those
    /// before it are done.
    pub(crate) fn has_come(&mut self) -> bool {
        let has_come = match &self.turn {
            Some((next, index)) => next.load(Ordering::Relaxed) > *index,
            None => false,
        };
        if has_come {
            self.turn = None;
        }
        has_come
    }

    /// Whether not even the state needs to be read any more. A contract can read a lot of it
    /// without a jump or a call.
    pub(crate) fn ends_reads(&self) -> bool {
        self.is_ahead && self.waiting.load(Ordering::Relaxed) > 0
    }

    pub(crate) fn trusts(&self) -> bool {
        self.trusts
    }

    pub(crate) fn assume(&mut self, check: Arc<Check>) {
        self.assumed.push(check);
    }

    /// Finds out whether all proofs are right that were taken to be right. If not, or if nobody
    /// needs to know any more, the brake is on.
    pub(crate) fn check_proofs(&mut self, known: &Known) {
        let assumed = std::mem::take(&mut self.assumed);
        if self.has_stopped() || assumed.is_empty() {
            return;
        }
        let are_right = known.are_right(&assumed, &|| self.ends_reads());
        if self.ends_reads() {
            self.stop = Some(Stop::Waiting);
        } else if !are_right {
            self.was_wrong = true;
        }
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
        if !self.has_stopped() {
            if self.waiting.load(Ordering::Relaxed) > 0 {
                self.stop = Some(Stop::Waiting);
            } else if self.checks.is_multiple_of(256) {
                if self.start.elapsed() >= self.most {
                    self.stop = Some(Stop::Time);
                } else if self.assumed.iter().any(|check| check.is_wrong()) {
                    self.was_wrong = true;
                }
            }
            self.checks = self.checks.wrapping_add(1);
        }
        self.has_stopped()
    }

    fn has_stopped(&self) -> bool {
        self.stop.is_some() || self.was_wrong
    }

    /// Whether what has just run may count.
    pub(crate) fn has_let_it_end(&self) -> bool {
        !self.has_stopped() && !self.ends_reads()
    }
}
