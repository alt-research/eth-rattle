// What a block reads by itself, before and after its transactions. Most of that can be read
// before the block comes, while nobody waits.

use std::sync::{Arc, Mutex};

use evm::{Errand, Fork, Slots, State};
use threads::{Begun, Crew, Work};
use u256::U256;

use crate::block::{
    BEACON_ROOTS, BEACON_ROOTS_KEPT, CONSOLIDATION_REQUESTS, HASHES_KEPT, HISTORY,
    WITHDRAWAL_REQUESTS, read_withdrawal,
};
use crate::config::Rules;
use crate::header::Header;

/// How many seconds there mostly are between two blocks.
const SECONDS_BETWEEN: u64 = 12;
/// The slots with the counts of requests, which each block reads.
const REQUEST_COUNTS: u64 = 4;
const READERS: usize = 8;

/// What a block reads that isn't for one of its transactions, as far as that is easy to say. The
/// idea is from Nethermind.
pub(crate) fn own_reads(
    header: &Header,
    rules: &Rules,
    withdrawals: Option<&[&[u8]]>,
) -> Vec<Errand> {
    let mut out = Vec::new();
    if rules.fork >= Fork::Cancun {
        out.extend(root_places(header.timestamp));
    }
    if rules.fork >= Fork::Prague {
        out.push(hash_place(header.number.wrapping_sub(1)));
    }
    out.push(Errand::Account(header.coinbase));
    for raw in withdrawals.unwrap_or(&[]) {
        // Whatever is wrong with one, the block finds out itself.
        if let Ok((address, _)) = read_withdrawal(raw) {
            out.push(Errand::Account(address));
        }
    }
    out
}

/// Where a block with this time puts the last root of the beacon chain.
fn root_places(time: u64) -> [Errand; 2] {
    let place = time % BEACON_ROOTS_KEPT;
    [place, place + BEACON_ROOTS_KEPT]
        .map(|place| Errand::SlotOf(BEACON_ROOTS, U256::from_u64(place)))
}

/// Where the hash of the block with this number goes.
fn hash_place(number: u64) -> Errand {
    Errand::SlotOf(HISTORY, U256::from_u64(number % HASHES_KEPT))
}

/// What the block after this one is going to read, if it comes when it should. `gap` is how much
/// later this one was than the one before. Where a contract isn't there yet, nothing is read.
fn next_reads(last: &Header, gap: u64) -> Vec<Errand> {
    let mut out = vec![hash_place(last.number)];
    out.extend(root_places(last.timestamp.wrapping_add(SECONDS_BETWEEN)));
    if gap != SECONDS_BETWEEN {
        out.extend(root_places(last.timestamp.wrapping_add(gap)));
    }
    for contract in [WITHDRAWAL_REQUESTS, CONSOLIDATION_REQUESTS] {
        let counts = (0..REQUEST_COUNTS).map(U256::from_u64);
        out.extend(counts.map(|place| Errand::SlotOf(contract, place)));
    }
    out
}

/// What has been read for the block after some state.
pub(crate) struct Ready {
    slots: Arc<Slots>,
    reading: Option<Begun<Reading>>,
}

struct Reading {
    base: Mutex<State>,
    errands: Vec<Errand>,
}

impl Work for Reading {
    type Own = Option<State>;
    type Done = ();

    fn start(&self) -> Option<State> {
        self.base.lock().ok().map(|base| base.share_on())
    }

    fn piece(&self, own: &mut Option<State>, index: usize) {
        if let Some(own) = own {
            own.fetch(&self.errands[index]);
        }
    }
}

impl Ready {
    /// Begins to read for the block after this one. Until `end`, the state has to stay.
    pub fn start(crew: &Crew, state: &mut State, last: &Header, gap: u64) -> Option<Ready> {
        let slots = Arc::new(Slots::new(state.root()));
        let mut base = state.share().ok()?;
        base.slots = Some(Arc::clone(&slots));
        let errands = next_reads(last, gap);
        let pieces = errands.len();
        let base = Mutex::new(base);
        let reading = crew.begin(Arc::new(Reading { base, errands }), pieces, READERS);
        Some(Ready {
            slots,
            reading: Some(reading),
        })
    }

    /// Waits until no thread has anything of the state.
    pub fn end(&mut self) {
        if let Some(reading) = self.reading.take() {
            reading.end();
        }
    }

    /// What has been read, if it is of the state with this root.
    pub fn slots(self, root: &evm::Hash) -> Option<Arc<Slots>> {
        Some(self.slots).filter(|slots| slots.is_of(root))
    }

    pub fn is_of(&self, root: &evm::Hash) -> bool {
        self.slots.is_of(root)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_block_that_comes_in_time_finds_all_slots() {
        let last = Header {
            number: 3 * HASHES_KEPT - 1,
            timestamp: 5 * BEACON_ROOTS_KEPT - 7,
            ..Header::default()
        };
        let rules = Rules::PRAGUE;
        for (gap, later) in [(12, 12), (24, 12), (24, 24), (0, 12), (6, 6)] {
            let next = Header {
                number: last.number + 1,
                timestamp: last.timestamp + later,
                ..Header::default()
            };
            let ready = next_reads(&last, gap);
            for read in own_reads(&next, &rules, None) {
                let is_slot = matches!(read, Errand::SlotOf(..));
                assert_eq!(ready.contains(&read), is_slot, "{gap} {later} {read:?}");
            }
        }
    }
}
