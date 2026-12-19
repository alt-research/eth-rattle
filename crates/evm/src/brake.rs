// Stopping calls that only somebody's question needs, as soon as there is something more
// important to do.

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

#[derive(Clone, Debug)]
pub struct Brake {
    /// How many wait for the state.
    waiting: Arc<AtomicUsize>,
    start: Instant,
    most: Duration,
    checks: u32,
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
            stop: None,
        }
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
