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

/// The bytes absorbed by each permutation.
const RATE: usize = 136;

/// One permutation, with all loops of a round written out.
fn permute(s: &mut [u64; 25]) {
    let mut a0 = s[0];
    let mut a1 = s[1];
    let mut a2 = s[2];
    let mut a3 = s[3];
    let mut a4 = s[4];
    let mut a5 = s[5];
    let mut a6 = s[6];
    let mut a7 = s[7];
    let mut a8 = s[8];
    let mut a9 = s[9];
    let mut a10 = s[10];
    let mut a11 = s[11];
    let mut a12 = s[12];
    let mut a13 = s[13];
    let mut a14 = s[14];
    let mut a15 = s[15];
    let mut a16 = s[16];
    let mut a17 = s[17];
    let mut a18 = s[18];
    let mut a19 = s[19];
    let mut a20 = s[20];
    let mut a21 = s[21];
    let mut a22 = s[22];
    let mut a23 = s[23];
    let mut a24 = s[24];
    for constant in ROUND_CONSTANTS {
        let c0 = a0 ^ a5 ^ a10 ^ a15 ^ a20;
        let c1 = a1 ^ a6 ^ a11 ^ a16 ^ a21;
        let c2 = a2 ^ a7 ^ a12 ^ a17 ^ a22;
        let c3 = a3 ^ a8 ^ a13 ^ a18 ^ a23;
        let c4 = a4 ^ a9 ^ a14 ^ a19 ^ a24;
        let d0 = c4 ^ c1.rotate_left(1);
        let d1 = c0 ^ c2.rotate_left(1);
        let d2 = c1 ^ c3.rotate_left(1);
        let d3 = c2 ^ c4.rotate_left(1);
        let d4 = c3 ^ c0.rotate_left(1);
        let b0 = a0 ^ d0;
        let b10 = (a1 ^ d1).rotate_left(1);
        let b20 = (a2 ^ d2).rotate_left(62);
        let b5 = (a3 ^ d3).rotate_left(28);
        let b15 = (a4 ^ d4).rotate_left(27);
        let b16 = (a5 ^ d0).rotate_left(36);
        let b1 = (a6 ^ d1).rotate_left(44);
        let b11 = (a7 ^ d2).rotate_left(6);
        let b21 = (a8 ^ d3).rotate_left(55);
        let b6 = (a9 ^ d4).rotate_left(20);
        let b7 = (a10 ^ d0).rotate_left(3);
        let b17 = (a11 ^ d1).rotate_left(10);
        let b2 = (a12 ^ d2).rotate_left(43);
        let b12 = (a13 ^ d3).rotate_left(25);
        let b22 = (a14 ^ d4).rotate_left(39);
        let b23 = (a15 ^ d0).rotate_left(41);
        let b8 = (a16 ^ d1).rotate_left(45);
        let b18 = (a17 ^ d2).rotate_left(15);
        let b3 = (a18 ^ d3).rotate_left(21);
        let b13 = (a19 ^ d4).rotate_left(8);
        let b14 = (a20 ^ d0).rotate_left(18);
        let b24 = (a21 ^ d1).rotate_left(2);
        let b9 = (a22 ^ d2).rotate_left(61);
        let b19 = (a23 ^ d3).rotate_left(56);
        let b4 = (a24 ^ d4).rotate_left(14);
        a0 = b0 ^ (!b1 & b2) ^ constant;
        a1 = b1 ^ (!b2 & b3);
        a2 = b2 ^ (!b3 & b4);
        a3 = b3 ^ (!b4 & b0);
        a4 = b4 ^ (!b0 & b1);
        a5 = b5 ^ (!b6 & b7);
        a6 = b6 ^ (!b7 & b8);
        a7 = b7 ^ (!b8 & b9);
        a8 = b8 ^ (!b9 & b5);
        a9 = b9 ^ (!b5 & b6);
        a10 = b10 ^ (!b11 & b12);
        a11 = b11 ^ (!b12 & b13);
        a12 = b12 ^ (!b13 & b14);
        a13 = b13 ^ (!b14 & b10);
        a14 = b14 ^ (!b10 & b11);
        a15 = b15 ^ (!b16 & b17);
        a16 = b16 ^ (!b17 & b18);
        a17 = b17 ^ (!b18 & b19);
        a18 = b18 ^ (!b19 & b15);
        a19 = b19 ^ (!b15 & b16);
        a20 = b20 ^ (!b21 & b22);
        a21 = b21 ^ (!b22 & b23);
        a22 = b22 ^ (!b23 & b24);
        a23 = b23 ^ (!b24 & b20);
        a24 = b24 ^ (!b20 & b21);
    }
    s[0] = a0;
    s[1] = a1;
    s[2] = a2;
    s[3] = a3;
    s[4] = a4;
    s[5] = a5;
    s[6] = a6;
    s[7] = a7;
    s[8] = a8;
    s[9] = a9;
    s[10] = a10;
    s[11] = a11;
    s[12] = a12;
    s[13] = a13;
    s[14] = a14;
    s[15] = a15;
    s[16] = a16;
    s[17] = a17;
    s[18] = a18;
    s[19] = a19;
    s[20] = a20;
    s[21] = a21;
    s[22] = a22;
    s[23] = a23;
    s[24] = a24;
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
        first_bytes(&state)
    }
}

/// Adds the bytes of a whole block to the state.
fn absorb(state: &mut [u64; 25], block: &[u8]) {
    let mut i = 0;
    while i < RATE / 8 {
        let mut word = [0u8; 8];
        word.copy_from_slice(&block[8 * i..8 * i + 8]);
        state[i] ^= u64::from_le_bytes(word);
        i += 1;
    }
    permute(state);
}

fn first_bytes(state: &[u64; 25]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 4 {
        out[8 * i..8 * i + 8].copy_from_slice(&state[i].to_le_bytes());
        i += 1;
    }
    out
}

/// The state after all of `data`, which `padding` comes after.
fn absorb_all(data: &[u8], padding: u8) -> [u64; 25] {
    let mut state = [0u64; 25];
    let mut rest = data;
    while rest.len() >= RATE {
        let (block, after) = rest.split_at(RATE);
        absorb(&mut state, block);
        rest = after;
    }
    let mut last = [0u8; RATE];
    last[..rest.len()].copy_from_slice(rest);
    last[rest.len()] = padding;
    last[RATE - 1] |= 0x80;
    absorb(&mut state, &last);
    state
}

pub fn keccak256(data: &[u8]) -> [u8; 32] {
    first_bytes(&absorb_all(data, 0x01))
}

/// The first `size` bytes that SHAKE256 gives.
pub fn shake256(data: &[u8], size: usize) -> Vec<u8> {
    let mut state = absorb_all(data, 0x1f);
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
