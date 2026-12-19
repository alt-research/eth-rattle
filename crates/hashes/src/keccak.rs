// Keccak-256 with the original padding, which is not that of SHA3-256, and
// SHAKE256, which is the same but for its padding and gives as much as one wants.

const ROUND_CONSTANTS: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

// The rotations and the order of the lanes for rho and pi in one pass.
const ROTATIONS: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];
const LANES: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

/// The bytes absorbed by each permutation.
const RATE: usize = 136;

fn permute(s: &mut [u64; 25]) {
    let mut round = 0;
    while round < 24 {
        let mut c = [0u64; 5];
        let mut x = 0;
        while x < 5 {
            c[x] = s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20];
            x += 1;
        }
        x = 0;
        while x < 5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            s[x] ^= d;
            s[x + 5] ^= d;
            s[x + 10] ^= d;
            s[x + 15] ^= d;
            s[x + 20] ^= d;
            x += 1;
        }
        let mut carried = s[1];
        let mut i = 0;
        while i < 24 {
            let lane = LANES[i];
            let next = s[lane];
            s[lane] = carried.rotate_left(ROTATIONS[i]);
            carried = next;
            i += 1;
        }
        let mut y = 0;
        while y < 25 {
            let (a0, a1, a2, a3, a4) = (s[y], s[y + 1], s[y + 2], s[y + 3], s[y + 4]);
            s[y] = a0 ^ (!a1 & a2);
            s[y + 1] = a1 ^ (!a2 & a3);
            s[y + 2] = a2 ^ (!a3 & a4);
            s[y + 3] = a3 ^ (!a4 & a0);
            s[y + 4] = a4 ^ (!a0 & a1);
            y += 5;
        }
        s[0] ^= ROUND_CONSTANTS[round];
        round += 1;
    }
}

/// Keccak-256 of data that comes in parts, with a hash at any time of what has
/// come so far.
#[derive(Clone, Debug)]
pub struct Keccak {
    state: [u64; 25],
    /// How many bytes the state has taken since it was last permuted.
    at: usize,
}

impl Default for Keccak {
    fn default() -> Keccak {
        Keccak::new()
    }
}

impl Keccak {
    pub fn new() -> Keccak {
        Keccak {
            state: [0; 25],
            at: 0,
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        for &byte in data {
            let at = self.at;
            self.state[at / 8] ^= (byte as u64) << (8 * (at % 8));
            if at + 1 == RATE {
                permute(&mut self.state);
                self.at = 0;
            } else {
                self.at = at + 1;
            }
        }
    }

    pub fn hash(&self) -> [u8; 32] {
        let mut state = self.state;
        state[self.at / 8] ^= 1 << (8 * (self.at % 8));
        state[RATE / 8 - 1] ^= 1 << 63;
        permute(&mut state);
        let mut out = [0u8; 32];
        let mut i = 0;
        while i < 32 {
            out[i] = (state[i / 8] >> (8 * (i % 8))) as u8;
            i += 1;
        }
        out
    }
}

/// Takes in all of `data`, which `padding` comes after.
fn absorb(data: &[u8], padding: u64) -> [u64; 25] {
    let mut state = [0u64; 25];
    let mut at = 0;
    while data.len() - at >= RATE {
        let mut i = 0;
        while i < RATE {
            state[i / 8] ^= (data[at + i] as u64) << (8 * (i % 8));
            i += 1;
        }
        permute(&mut state);
        at += RATE;
    }
    let mut i = 0;
    while at + i < data.len() {
        state[i / 8] ^= (data[at + i] as u64) << (8 * (i % 8));
        i += 1;
    }
    state[i / 8] ^= padding << (8 * (i % 8));
    state[RATE / 8 - 1] ^= 1 << 63;
    permute(&mut state);
    state
}

pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let state = absorb(data, 0x01);
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = (state[i / 8] >> (8 * (i % 8))) as u8;
        i += 1;
    }
    out
}

/// The first `size` bytes that SHAKE256 gives.
pub fn shake256(data: &[u8], size: usize) -> Vec<u8> {
    let mut state = absorb(data, 0x1f);
    let mut out = Vec::with_capacity(size);
    let mut i = 0;
    while out.len() < size {
        if i == RATE {
            permute(&mut state);
            i = 0;
        }
        out.push((state[i / 8] >> (8 * (i % 8))) as u8);
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parts_give_the_same_hash() {
        let data: Vec<u8> = (0..700).map(|i| (i * 7 % 251) as u8).collect();
        for size in [1, 7, 135, 136, 137, 300] {
            let mut parts = Keccak::new();
            let mut done = 0;
            for part in data.chunks(size) {
                parts.update(part);
                done += part.len();
                assert_eq!(parts.hash(), keccak256(&data[..done]));
            }
        }
    }
}
