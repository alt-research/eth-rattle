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
    /// Whether a transaction ends as soon as others have changed something that it has read.
    ends_when_old: bool,
    /// Whether they have.
    pub was_old: bool,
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
            ends_when_old: false,
            was_old: false,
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

    /// The same for a transaction that can begin again. It ends as soon as others have shown that
    /// it has read something outdated.
    pub fn ending_when_old(self) -> Brake {
        Brake {
            ends_when_old: true,
            ..self
        }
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

    /// Whether a transaction that ends once it is old should find out now whether it is. All
    /// threads ask for the same changes, so each does so only now and then.
    pub(crate) fn looks_at_others(&self) -> bool {
        self.ends_when_old && !self.was_old && self.checks.is_multiple_of(16)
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
        self.stop.is_some() || self.was_wrong || self.was_old
    }

    /// Whether what has just run may count.
    pub(crate) fn has_let_it_end(&self) -> bool {
        !self.has_stopped() && !self.ends_reads()
    }
}

#[cfg(test)]
mod tests {
    use u256::U256;

    use super::*;
    use crate::{Address, Block, Evm, Fork, Meter, State, Transaction};

    const SENDER: Address = [1; 20];
    const CONTRACT: Address = [2; 20];

    /// Code without a jump or a call can take long too, and has to ask often enough.
    #[test]
    fn lines_ask_too() {
        const TIMES: usize = 500;
        // What the line consists of, and after how many of these it has to have asked again.
        let steps: [(&str, &[u8], usize); 10] = [
            ("EXP", &[0x60, 3, 0x60, 2, 0x0a, 0x50], 1),
            (
                "KECCAK256 of a fixed place",
                &[0x61, 0x40, 0, 0x5f, 0x20, 0x50],
                1,
            ),
            ("KECCAK256", &[0x59, 0x5f, 0x20, 0x50], 1),
            ("SLOAD", &[0x5a, 0x54, 0x50], 1),
            ("BALANCE", &[0x5a, 0x31, 0x50], 1),
            ("CODECOPY", &[0x61, 0x40, 0, 0x5f, 0x5f, 0x39], 1),
            ("EXTCODECOPY", &[0x61, 0x40, 0, 0x5f, 0x5f, 0x30, 0x3c], 1),
            ("MCOPY", &[0x61, 0x40, 0, 0x5f, 0x5f, 0x5e], 1),
            ("LOG0", &[0x60, 0x40, 0x5f, 0xa0], 1),
            // These are short, so once for some of them is enough.
            ("MULMOD", &[0x5a, 0x5a, 0x5a, 0x09, 0x50], 64),
        ];
        for (name, step, apart) in steps {
            // Without waiting for code to be run often, and with nothing but single bytes.
            for hot_after in [0, u64::MAX] {
                let mut state = State::new();
                state.hot_after = hot_after;
                let mut code = vec![0x5f, 0x61, 0x3f, 0xe0, 0x52];
                code.extend(step.repeat(TIMES));
                state.set_code(&CONTRACT, code);
                state.finish_transaction(Fork::Osaka);
                state.commit().unwrap();
                let most = Duration::from_secs(60);
                let nobody = Arc::new(AtomicUsize::new(0));
                state.brake = Some(Box::new(Brake::ahead(nobody, most, false)));
                let outcome = Evm {
                    state: &mut state,
                    block: &Block {
                        chain_id: 1,
                        number: 1,
                        timestamp: 1,
                        coinbase: [5; 20],
                        gas_limit: 30_000_000,
                        base_fee: u256::ZERO,
                        prev_randao: [0; 32],
                        blob_base_fee: u256::ZERO,
                        slot_number: 0,
                        hashes: Vec::new(),
                        has_all_hashes: false,
                    },
                    transaction: &Transaction {
                        origin: SENDER,
                        gas_price: u256::ZERO,
                        blob_hashes: Vec::new(),
                    },
                    fork: Fork::Osaka,
                    frames: None,
                }
                .call(
                    SENDER,
                    CONTRACT,
                    U256::from_u64(0),
                    Vec::new(),
                    Meter::new(50_000_000, 0),
                    false,
                );
                assert!(outcome.is_ok_and(|outcome| outcome.success), "{name}");
                let checks = state.brake.as_ref().unwrap().checks as usize;
                let least = TIMES / apart;
                assert!(
                    checks >= least,
                    "{name} after {hot_after}: {checks} of {least}"
                );
            }
        }
    }
}
