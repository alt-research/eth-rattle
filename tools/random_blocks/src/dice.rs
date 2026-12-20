//! Choices that are the same each time for the same seed.

pub struct Dice(u64);

impl Dice {
    pub fn new(seed: u64) -> Dice {
        Dice(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    pub fn any(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    pub fn below(&mut self, end: u64) -> u64 {
        (self.any() >> 11) % end
    }

    /// Whether it is the one case out of so many.
    pub fn one_in(&mut self, cases: u64) -> bool {
        self.below(cases) == 0
    }

    pub fn pick<T: Clone>(&mut self, items: &[T]) -> T {
        items[self.below(items.len() as u64) as usize].clone()
    }

    pub fn bytes(&mut self, size: u64) -> Vec<u8> {
        (0..size).map(|_| self.any() as u8).collect()
    }

    /// Bytes that code could take for small numbers.
    pub fn small_bytes(&mut self, size: u64) -> Vec<u8> {
        (0..size).map(|_| self.below(5) as u8).collect()
    }
}
