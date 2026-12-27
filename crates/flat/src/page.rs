// One page of the file. It has a sum of all that follows, how many of its bytes are used, a
// note whether something has gone on to the next page, and then values in no order, each with
// its key and its length before it.
//
// A page whose sum is wrong was only partly written, or somebody reads it while it is being
// written. Nobody knows what it had, so nothing that it says counts.

use crate::key::{Key, Secret, u64_at};

pub(crate) const PAGE_SIZE: usize = 4096;
/// Where the first value starts.
const START: usize = 12;
/// What a value has before it.
pub(crate) const PREFIX: usize = 17;
/// No value is longer, since one byte has its length, and the log needs one number more.
pub(crate) const MOST_VALUE: usize = 254;
/// How many bytes there are for values.
pub(crate) const ROOM: usize = PAGE_SIZE - START;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Look {
    /// Where the value starts and ends.
    At(usize, usize),
    /// It isn't here. If this says so, it can be on the next page.
    Absent(bool),
    Damaged,
}

fn mix(lane: u64, word: u64) -> u64 {
    (lane ^ word)
        .wrapping_mul(0x9e37_79b9_7f4a_7c15)
        .rotate_left(29)
}

/// A sum that shows whether bytes have changed by accident. Any change to a single word
/// changes it.
pub(crate) fn sum_of(bytes: &[u8], secret: &Secret, place: u64) -> u64 {
    let mut a = secret.first ^ place;
    let mut b = secret.second;
    let mut c = !secret.first;
    let mut d = !secret.second ^ bytes.len() as u64;
    let mut at = 0;
    while at + 32 <= bytes.len() {
        a = mix(a, u64_at(bytes, at));
        b = mix(b, u64_at(bytes, at + 8));
        c = mix(c, u64_at(bytes, at + 16));
        d = mix(d, u64_at(bytes, at + 24));
        at += 32;
    }
    while at < bytes.len() {
        let mut word = [0; 8];
        let mut i = 0;
        while i < 8 && at + i < bytes.len() {
            word[i] = bytes[at + i];
            i += 1;
        }
        a = mix(a, u64::from_le_bytes(word));
        at += 8;
    }
    mix(mix(mix(mix(a, b), c), d), place)
}

fn used(bytes: &[u8]) -> usize {
    u16::from_le_bytes([bytes[8], bytes[9]]) as usize
}

fn set_used(bytes: &mut [u8], used: usize) {
    let used = (used as u16).to_le_bytes();
    bytes[8] = used[0];
    bytes[9] = used[1];
}

pub(crate) fn goes_on(bytes: &[u8]) -> bool {
    bytes[10] != 0
}

/// Notes that something is on the next page. That never goes away again.
pub(crate) fn go_on(bytes: &mut [u8]) {
    bytes[10] = 1;
}

/// A page with nothing on it.
pub(crate) fn clear(bytes: &mut [u8]) {
    bytes.fill(0);
    set_used(bytes, START);
}

/// Puts the sum in, after all changes.
pub(crate) fn seal(bytes: &mut [u8], secret: &Secret, place: u64) {
    let sum = sum_of(&bytes[8..PAGE_SIZE], secret, place).to_le_bytes();
    bytes[..8].copy_from_slice(&sum);
}

pub(crate) fn is_whole(bytes: &[u8], secret: &Secret, place: u64) -> bool {
    u64_at(bytes, 0) == sum_of(&bytes[8..PAGE_SIZE], secret, place)
        && used(bytes) >= START
        && used(bytes) <= PAGE_SIZE
}

/// Looks for a value on a page that is whole.
pub(crate) fn look(bytes: &[u8], key: &Key) -> Look {
    let end = used(bytes);
    let mut at = START;
    while at < end {
        if at + PREFIX > end {
            return Look::Damaged;
        }
        let start = at + PREFIX;
        let next = start + bytes[at + 16] as usize;
        if next > end {
            return Look::Damaged;
        }
        if u64_at(bytes, at) == key.high && u64_at(bytes, at + 8) == key.low {
            return Look::At(start, next);
        }
        at = next;
    }
    Look::Absent(goes_on(bytes))
}

/// Gives all values of a page that is whole to somebody. Says whether the page makes sense.
pub(crate) fn each(bytes: &[u8], mut take: impl FnMut(Key, &[u8])) -> bool {
    let end = used(bytes);
    let mut at = START;
    while at < end {
        if at + PREFIX > end {
            return false;
        }
        let start = at + PREFIX;
        let next = start + bytes[at + 16] as usize;
        if next > end {
            return false;
        }
        let key = Key {
            high: u64_at(bytes, at),
            low: u64_at(bytes, at + 8),
        };
        take(key, &bytes[start..next]);
        at = next;
    }
    true
}

/// How many bytes the values of a page take.
pub(crate) fn taken(bytes: &[u8]) -> u64 {
    (used(bytes) - START) as u64
}

/// Takes out what `look` has found.
pub(crate) fn remove(bytes: &mut [u8], start: usize, next: usize) {
    let end = used(bytes);
    bytes.copy_within(next..end, start - PREFIX);
    let now = end - (next - (start - PREFIX));
    bytes[now..end].fill(0);
    set_used(bytes, now);
}

/// Adds a value that isn't there yet. Says whether there was room for it.
pub(crate) fn add(bytes: &mut [u8], key: &Key, value: &[u8]) -> bool {
    let at = used(bytes);
    let end = at + PREFIX + value.len();
    if value.len() > MOST_VALUE || end > PAGE_SIZE {
        return false;
    }
    bytes[at..at + 8].copy_from_slice(&key.high.to_le_bytes());
    bytes[at + 8..at + 16].copy_from_slice(&key.low.to_le_bytes());
    bytes[at + 16] = value.len() as u8;
    bytes[at + PREFIX..end].copy_from_slice(value);
    set_used(bytes, end);
    true
}
