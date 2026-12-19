// Secret numbers from one secret seed.

use hashes::keccak256;

/// Gives numbers that nobody can tell from random ones without the seed, which
/// has to come from the operating system.
#[derive(Clone)]
pub struct Random {
    seed: [u8; 32],
    count: u64,
}

impl Random {
    pub fn new(seed: [u8; 32]) -> Random {
        Random { seed, count: 0 }
    }

    pub fn take(&mut self) -> [u8; 32] {
        self.count += 1;
        let mut message = self.seed.to_vec();
        message.extend_from_slice(&self.count.to_be_bytes());
        keccak256(&message)
    }
}
