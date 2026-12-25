// Keccak-256 with the original padding, which is not that of SHA3-256, and
// SHAKE256, which is the same but for its padding and gives as much as one wants.

#[cfg(feature = "simd")]
use std::simd::u64x4;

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

/// Four permutations at once, of states whose words lie side by side: `s[k][j]`
/// is word `k` of state `j`. The vector instructions of the processor that Rattle
/// builds for take not much longer for four than for one.
#[cfg(feature = "simd")]
fn permute_four(s: &mut [[u64; 4]; 25]) {
    let mut a0 = u64x4::from_array(s[0]);
    let mut a1 = u64x4::from_array(s[1]);
    let mut a2 = u64x4::from_array(s[2]);
    let mut a3 = u64x4::from_array(s[3]);
    let mut a4 = u64x4::from_array(s[4]);
    let mut a5 = u64x4::from_array(s[5]);
    let mut a6 = u64x4::from_array(s[6]);
    let mut a7 = u64x4::from_array(s[7]);
    let mut a8 = u64x4::from_array(s[8]);
    let mut a9 = u64x4::from_array(s[9]);
    let mut a10 = u64x4::from_array(s[10]);
    let mut a11 = u64x4::from_array(s[11]);
    let mut a12 = u64x4::from_array(s[12]);
    let mut a13 = u64x4::from_array(s[13]);
    let mut a14 = u64x4::from_array(s[14]);
    let mut a15 = u64x4::from_array(s[15]);
    let mut a16 = u64x4::from_array(s[16]);
    let mut a17 = u64x4::from_array(s[17]);
    let mut a18 = u64x4::from_array(s[18]);
    let mut a19 = u64x4::from_array(s[19]);
    let mut a20 = u64x4::from_array(s[20]);
    let mut a21 = u64x4::from_array(s[21]);
    let mut a22 = u64x4::from_array(s[22]);
    let mut a23 = u64x4::from_array(s[23]);
    let mut a24 = u64x4::from_array(s[24]);
    for constant in ROUND_CONSTANTS {
        let c0 = a0 ^ a5 ^ a10 ^ a15 ^ a20;
        let c1 = a1 ^ a6 ^ a11 ^ a16 ^ a21;
        let c2 = a2 ^ a7 ^ a12 ^ a17 ^ a22;
        let c3 = a3 ^ a8 ^ a13 ^ a18 ^ a23;
        let c4 = a4 ^ a9 ^ a14 ^ a19 ^ a24;
        let d0 = c4 ^ rotate(c1, 1, 63);
        let d1 = c0 ^ rotate(c2, 1, 63);
        let d2 = c1 ^ rotate(c3, 1, 63);
        let d3 = c2 ^ rotate(c4, 1, 63);
        let d4 = c3 ^ rotate(c0, 1, 63);
        let b0 = a0 ^ d0;
        let b10 = rotate(a1 ^ d1, 1, 63);
        let b20 = rotate(a2 ^ d2, 62, 2);
        let b5 = rotate(a3 ^ d3, 28, 36);
        let b15 = rotate(a4 ^ d4, 27, 37);
        let b16 = rotate(a5 ^ d0, 36, 28);
        let b1 = rotate(a6 ^ d1, 44, 20);
        let b11 = rotate(a7 ^ d2, 6, 58);
        let b21 = rotate(a8 ^ d3, 55, 9);
        let b6 = rotate(a9 ^ d4, 20, 44);
        let b7 = rotate(a10 ^ d0, 3, 61);
        let b17 = rotate(a11 ^ d1, 10, 54);
        let b2 = rotate(a12 ^ d2, 43, 21);
        let b12 = rotate(a13 ^ d3, 25, 39);
        let b22 = rotate(a14 ^ d4, 39, 25);
        let b23 = rotate(a15 ^ d0, 41, 23);
        let b8 = rotate(a16 ^ d1, 45, 19);
        let b18 = rotate(a17 ^ d2, 15, 49);
        let b3 = rotate(a18 ^ d3, 21, 43);
        let b13 = rotate(a19 ^ d4, 8, 56);
        let b14 = rotate(a20 ^ d0, 18, 46);
        let b24 = rotate(a21 ^ d1, 2, 62);
        let b9 = rotate(a22 ^ d2, 61, 3);
        let b19 = rotate(a23 ^ d3, 56, 8);
        let b4 = rotate(a24 ^ d4, 14, 50);
        a0 = b0 ^ (!b1 & b2) ^ u64x4::splat(constant);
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
    s[0] = a0.to_array();
    s[1] = a1.to_array();
    s[2] = a2.to_array();
    s[3] = a3.to_array();
    s[4] = a4.to_array();
    s[5] = a5.to_array();
    s[6] = a6.to_array();
    s[7] = a7.to_array();
    s[8] = a8.to_array();
    s[9] = a9.to_array();
    s[10] = a10.to_array();
    s[11] = a11.to_array();
    s[12] = a12.to_array();
    s[13] = a13.to_array();
    s[14] = a14.to_array();
    s[15] = a15.to_array();
    s[16] = a16.to_array();
    s[17] = a17.to_array();
    s[18] = a18.to_array();
    s[19] = a19.to_array();
    s[20] = a20.to_array();
    s[21] = a21.to_array();
    s[22] = a22.to_array();
    s[23] = a23.to_array();
    s[24] = a24.to_array();
}

#[cfg(feature = "simd")]
#[inline(always)]
fn rotate(v: u64x4, left: u64, right: u64) -> u64x4 {
    v << u64x4::splat(left) | v >> u64x4::splat(right)
}

/// The same, one after another, where there are no vectors: rustc has them only
/// in its nightly versions.
#[cfg(not(feature = "simd"))]
fn permute_four(s: &mut [[u64; 4]; 25]) {
    let mut j = 0;
    while j < 4 {
        let mut one = [0u64; 25];
        let mut k = 0;
        while k < 25 {
            one[k] = s[k][j];
            k += 1;
        }
        permute(&mut one);
        k = 0;
        while k < 25 {
            s[k][j] = one[k];
            k += 1;
        }
        j += 1;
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
        let mut i = 0;
        // A byte at a time until a block begins, then whole blocks, then the rest.
        while i < data.len() && self.at != 0 {
            self.take(data[i]);
            i += 1;
        }
        while data.len() - i >= RATE {
            absorb(&mut self.state, &data[i..i + RATE]);
            i += RATE;
        }
        while i < data.len() {
            self.take(data[i]);
            i += 1;
        }
    }

    fn take(&mut self, byte: u8) {
        let at = self.at;
        self.state[at / 8] ^= (byte as u64) << (8 * (at % 8));
        if at + 1 == RATE {
            permute(&mut self.state);
            self.at = 0;
        } else {
            self.at = at + 1;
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

/// Keccak-256 of four inputs at once, with the four states in one vector. Inputs that
/// take a different number of blocks leave some of it idle, so if they differ much
/// they are hashed one after another.
pub fn keccak256_four(inputs: [&[u8]; 4]) -> [[u8; 32]; 4] {
    let mut blocks = [0usize; 4];
    let mut most = 0;
    let mut all = 0;
    let mut j = 0;
    while j < 4 {
        blocks[j] = inputs[j].len() / RATE + 1;
        most = most.max(blocks[j]);
        all += blocks[j];
        j += 1;
    }
    // A permutation of four states takes about as long as two of one.
    if 2 * most > all {
        return [
            keccak256(inputs[0]),
            keccak256(inputs[1]),
            keccak256(inputs[2]),
            keccak256(inputs[3]),
        ];
    }
    let mut lanes = [[0u64; 4]; 25];
    let mut out = [[0u8; 32]; 4];
    let mut round = 0;
    while round < most {
        j = 0;
        while j < 4 {
            let start = RATE * round;
            if round + 1 < blocks[j] {
                take_block(&mut lanes, j, &inputs[j][start..start + RATE]);
            } else if round + 1 == blocks[j] {
                let rest = &inputs[j][start..];
                let mut block = [0u8; RATE];
                block[..rest.len()].copy_from_slice(rest);
                block[rest.len()] = 0x01;
                block[RATE - 1] |= 0x80;
                take_block(&mut lanes, j, &block);
            }
            j += 1;
        }
        permute_four(&mut lanes);
        j = 0;
        while j < 4 {
            if round + 1 == blocks[j] {
                let mut k = 0;
                while k < 4 {
                    out[j][8 * k..8 * k + 8].copy_from_slice(&lanes[k][j].to_le_bytes());
                    k += 1;
                }
            }
            j += 1;
        }
        round += 1;
    }
    out
}

/// Adds a whole block to the state in lane `j`.
fn take_block(lanes: &mut [[u64; 4]; 25], j: usize, block: &[u8]) {
    let mut k = 0;
    while k < RATE / 8 {
        let mut word = [0u8; 8];
        word.copy_from_slice(&block[8 * k..8 * k + 8]);
        lanes[k][j] ^= u64::from_le_bytes(word);
        k += 1;
    }
}

/// Keccak-256 of each input, four at a time. Four take as long as the longest of them, so those
/// of about the same length go together.
pub fn keccak256_many(inputs: &[&[u8]]) -> Vec<[u8; 32]> {
    let mut order: Vec<usize> = (0..inputs.len()).collect();
    order.sort_by_key(|&index| inputs[index].len());
    let mut out = vec![[0u8; 32]; inputs.len()];
    let mut i = 0;
    while i < order.len() {
        let mut four: [&[u8]; 4] = [&[], &[], &[], &[]];
        let mut j = 0;
        while j < 4 && i + j < order.len() {
            four[j] = inputs[order[i + j]];
            j += 1;
        }
        let hashes = keccak256_four(four);
        let mut k = 0;
        while k < j {
            out[order[i + k]] = hashes[k];
            k += 1;
        }
        i += j;
    }
    out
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
        for size in [1, 7, 135, 136, 137, 272, 300, 700] {
            let mut parts = Keccak::new();
            let mut done = 0;
            for part in data.chunks(size) {
                parts.update(part);
                done += part.len();
                assert_eq!(parts.hash(), keccak256(&data[..done]));
            }
        }
    }

    #[test]
    fn four_at_once_give_the_same_hashes() {
        let data: Vec<u8> = (0..300).map(|i| (i * 13 % 251) as u8).collect();
        for size in [0, 1, 58, 76, 135, 136, 137, 300] {
            let inputs = [
                &data[..size],
                &data[1..size + 1 - size.min(1)],
                &data[300 - size..],
                &data[..size / 2],
            ];
            let four = keccak256_four(inputs);
            for j in 0..4 {
                assert_eq!(four[j], keccak256(inputs[j]));
            }
        }
    }

    /// Longer inputs, of about the same size or not, and any number of them.
    #[test]
    fn many_give_the_same_hashes() {
        let data: Vec<u8> = (0..3000).map(|i| (i * 31 % 253) as u8).collect();
        let sizes = [
            2600, 2610, 2590, 2720, 135, 136, 271, 272, 273, 0, 3000, 5, 1000,
        ];
        let mut inputs = Vec::new();
        for (j, &size) in sizes.iter().enumerate() {
            inputs.push(&data[j..j + size.min(3000 - j)]);
        }
        for count in 0..=inputs.len() {
            let many = keccak256_many(&inputs[..count]);
            assert_eq!(many.len(), count);
            for j in 0..count {
                assert_eq!(many[j], keccak256(inputs[j]));
            }
        }
        for start in 0..inputs.len() - 4 {
            let four = [
                inputs[start],
                inputs[start + 1],
                inputs[start + 2],
                inputs[start + 3],
            ];
            let hashes = keccak256_four(four);
            for j in 0..4 {
                assert_eq!(hashes[j], keccak256(four[j]));
            }
        }
    }
}
