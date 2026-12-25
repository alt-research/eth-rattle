// Keccak-256 with the original padding, which is not that of SHA3-256, and
// SHAKE256, which is the same but for its padding and gives as much as one wants.

#[cfg(feature = "simd")]
use std::simd::u64x4;

/// Two for each turn, since a turn does two rounds.
const ROUND_CONSTANTS: [[u64; 2]; 12] = [
    [0x0000000000000001, 0x0000000000008082],
    [0x800000000000808a, 0x8000000080008000],
    [0x000000000000808b, 0x0000000080000001],
    [0x8000000080008081, 0x8000000000008009],
    [0x000000000000008a, 0x0000000000000088],
    [0x0000000080008009, 0x000000008000000a],
    [0x000000008000808b, 0x800000000000008b],
    [0x8000000000008089, 0x8000000000008003],
    [0x8000000000008002, 0x8000000000000080],
    [0x000000000000800a, 0x800000008000000a],
    [0x8000000080008081, 0x8000000000008080],
    [0x0000000080000001, 0x8000000080008008],
];

/// The bytes absorbed by each permutation.
const RATE: usize = 136;

/// One permutation, with all loops of two rounds written out. Each round goes by the rows that it
/// makes. The first leaves its rows in other places than the second, so that no word has to move.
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
    let mut c0 = a0 ^ (a5 ^ (a10 ^ (a15 ^ a20)));
    let mut c1 = a1 ^ (a6 ^ (a11 ^ (a16 ^ a21)));
    let mut c2 = a2 ^ (a7 ^ (a12 ^ (a17 ^ a22)));
    let mut c3 = a3 ^ (a8 ^ (a13 ^ (a18 ^ a23)));
    let mut c4 = a4 ^ (a9 ^ (a14 ^ (a19 ^ a24)));
    for [first, second] in ROUND_CONSTANTS {
        let d0 = c4 ^ c1.rotate_left(1);
        let d1 = c0 ^ c2.rotate_left(1);
        let d2 = c1 ^ c3.rotate_left(1);
        let d3 = c2 ^ c4.rotate_left(1);
        let d4 = c3 ^ c0.rotate_left(1);
        let b0 = a0 ^ d0;
        let b1 = (a6 ^ d1).rotate_left(44);
        let b2 = (a12 ^ d2).rotate_left(43);
        let b3 = (a18 ^ d3).rotate_left(21);
        let b4 = (a24 ^ d4).rotate_left(14);
        let e0 = b0 ^ (!b1 & b2) ^ first;
        let e1 = b1 ^ (!b2 & b3);
        let e2 = b2 ^ (!b3 & b4);
        let e3 = b3 ^ (!b4 & b0);
        let e4 = b4 ^ (!b0 & b1);
        let b0 = (a3 ^ d3).rotate_left(28);
        let b1 = (a9 ^ d4).rotate_left(20);
        let b2 = (a10 ^ d0).rotate_left(3);
        let b3 = (a16 ^ d1).rotate_left(45);
        let b4 = (a22 ^ d2).rotate_left(61);
        let e5 = b0 ^ (!b1 & b2);
        let e6 = b1 ^ (!b2 & b3);
        let e7 = b2 ^ (!b3 & b4);
        let e8 = b3 ^ (!b4 & b0);
        let e9 = b4 ^ (!b0 & b1);
        let b0 = (a1 ^ d1).rotate_left(1);
        let b1 = (a7 ^ d2).rotate_left(6);
        let b2 = (a13 ^ d3).rotate_left(25);
        let b3 = (a19 ^ d4).rotate_left(8);
        let b4 = (a20 ^ d0).rotate_left(18);
        let e10 = b0 ^ (!b1 & b2);
        let e11 = b1 ^ (!b2 & b3);
        let e12 = b2 ^ (!b3 & b4);
        let e13 = b3 ^ (!b4 & b0);
        let e14 = b4 ^ (!b0 & b1);
        let b0 = (a4 ^ d4).rotate_left(27);
        let b1 = (a5 ^ d0).rotate_left(36);
        let b2 = (a11 ^ d1).rotate_left(10);
        let b3 = (a17 ^ d2).rotate_left(15);
        let b4 = (a23 ^ d3).rotate_left(56);
        let e15 = b0 ^ (!b1 & b2);
        let e16 = b1 ^ (!b2 & b3);
        let e17 = b2 ^ (!b3 & b4);
        let e18 = b3 ^ (!b4 & b0);
        let e19 = b4 ^ (!b0 & b1);
        let b0 = (a2 ^ d2).rotate_left(62);
        let b1 = (a8 ^ d3).rotate_left(55);
        let b2 = (a14 ^ d4).rotate_left(39);
        let b3 = (a15 ^ d0).rotate_left(41);
        let b4 = (a21 ^ d1).rotate_left(2);
        let e20 = b0 ^ (!b1 & b2);
        let e21 = b1 ^ (!b2 & b3);
        let e22 = b2 ^ (!b3 & b4);
        let e23 = b3 ^ (!b4 & b0);
        let e24 = b4 ^ (!b0 & b1);
        c0 = e0 ^ (e5 ^ (e10 ^ (e15 ^ (e20))));
        c1 = e1 ^ (e6 ^ (e11 ^ (e16 ^ (e21))));
        c2 = e2 ^ (e7 ^ (e12 ^ (e17 ^ (e22))));
        c3 = e3 ^ (e8 ^ (e13 ^ (e18 ^ (e23))));
        c4 = e4 ^ (e9 ^ (e14 ^ (e19 ^ (e24))));
        let d0 = c4 ^ c1.rotate_left(1);
        let d1 = c0 ^ c2.rotate_left(1);
        let d2 = c1 ^ c3.rotate_left(1);
        let d3 = c2 ^ c4.rotate_left(1);
        let d4 = c3 ^ c0.rotate_left(1);
        let b0 = e0 ^ d0;
        let b1 = (e6 ^ d1).rotate_left(44);
        let b2 = (e12 ^ d2).rotate_left(43);
        let b3 = (e18 ^ d3).rotate_left(21);
        let b4 = (e24 ^ d4).rotate_left(14);
        a0 = b0 ^ (!b1 & b2) ^ second;
        a1 = b1 ^ (!b2 & b3);
        a2 = b2 ^ (!b3 & b4);
        a3 = b3 ^ (!b4 & b0);
        a4 = b4 ^ (!b0 & b1);
        let b0 = (e3 ^ d3).rotate_left(28);
        let b1 = (e9 ^ d4).rotate_left(20);
        let b2 = (e10 ^ d0).rotate_left(3);
        let b3 = (e16 ^ d1).rotate_left(45);
        let b4 = (e22 ^ d2).rotate_left(61);
        a5 = b0 ^ (!b1 & b2);
        a6 = b1 ^ (!b2 & b3);
        a7 = b2 ^ (!b3 & b4);
        a8 = b3 ^ (!b4 & b0);
        a9 = b4 ^ (!b0 & b1);
        let b0 = (e1 ^ d1).rotate_left(1);
        let b1 = (e7 ^ d2).rotate_left(6);
        let b2 = (e13 ^ d3).rotate_left(25);
        let b3 = (e19 ^ d4).rotate_left(8);
        let b4 = (e20 ^ d0).rotate_left(18);
        a10 = b0 ^ (!b1 & b2);
        a11 = b1 ^ (!b2 & b3);
        a12 = b2 ^ (!b3 & b4);
        a13 = b3 ^ (!b4 & b0);
        a14 = b4 ^ (!b0 & b1);
        let b0 = (e4 ^ d4).rotate_left(27);
        let b1 = (e5 ^ d0).rotate_left(36);
        let b2 = (e11 ^ d1).rotate_left(10);
        let b3 = (e17 ^ d2).rotate_left(15);
        let b4 = (e23 ^ d3).rotate_left(56);
        a15 = b0 ^ (!b1 & b2);
        a16 = b1 ^ (!b2 & b3);
        a17 = b2 ^ (!b3 & b4);
        a18 = b3 ^ (!b4 & b0);
        a19 = b4 ^ (!b0 & b1);
        let b0 = (e2 ^ d2).rotate_left(62);
        let b1 = (e8 ^ d3).rotate_left(55);
        let b2 = (e14 ^ d4).rotate_left(39);
        let b3 = (e15 ^ d0).rotate_left(41);
        let b4 = (e21 ^ d1).rotate_left(2);
        a20 = b0 ^ (!b1 & b2);
        a21 = b1 ^ (!b2 & b3);
        a22 = b2 ^ (!b3 & b4);
        a23 = b3 ^ (!b4 & b0);
        a24 = b4 ^ (!b0 & b1);
        c0 = a0 ^ (a5 ^ (a10 ^ (a15 ^ (a20))));
        c1 = a1 ^ (a6 ^ (a11 ^ (a16 ^ (a21))));
        c2 = a2 ^ (a7 ^ (a12 ^ (a17 ^ (a22))));
        c3 = a3 ^ (a8 ^ (a13 ^ (a18 ^ (a23))));
        c4 = a4 ^ (a9 ^ (a14 ^ (a19 ^ (a24))));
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
///
/// It is like `permute`, but adds up the columns while it makes them. Rattle's compiler does
/// better with that here.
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
    let mut c0 = a0 ^ (a5 ^ (a10 ^ (a15 ^ a20)));
    let mut c1 = a1 ^ (a6 ^ (a11 ^ (a16 ^ a21)));
    let mut c2 = a2 ^ (a7 ^ (a12 ^ (a17 ^ a22)));
    let mut c3 = a3 ^ (a8 ^ (a13 ^ (a18 ^ a23)));
    let mut c4 = a4 ^ (a9 ^ (a14 ^ (a19 ^ a24)));
    for [first, second] in ROUND_CONSTANTS {
        let d0 = c4 ^ rotate(c1, 1, 63);
        let d1 = c0 ^ rotate(c2, 1, 63);
        let d2 = c1 ^ rotate(c3, 1, 63);
        let d3 = c2 ^ rotate(c4, 1, 63);
        let d4 = c3 ^ rotate(c0, 1, 63);
        let b0 = a0 ^ d0;
        let b1 = rotate(a6 ^ d1, 44, 20);
        let b2 = rotate(a12 ^ d2, 43, 21);
        let b3 = rotate(a18 ^ d3, 21, 43);
        let b4 = rotate(a24 ^ d4, 14, 50);
        let e0 = b0 ^ (!b1 & b2) ^ u64x4::splat(first);
        c0 = e0;
        let e1 = b1 ^ (!b2 & b3);
        c1 = e1;
        let e2 = b2 ^ (!b3 & b4);
        c2 = e2;
        let e3 = b3 ^ (!b4 & b0);
        c3 = e3;
        let e4 = b4 ^ (!b0 & b1);
        c4 = e4;
        let b0 = rotate(a3 ^ d3, 28, 36);
        let b1 = rotate(a9 ^ d4, 20, 44);
        let b2 = rotate(a10 ^ d0, 3, 61);
        let b3 = rotate(a16 ^ d1, 45, 19);
        let b4 = rotate(a22 ^ d2, 61, 3);
        let e5 = b0 ^ (!b1 & b2);
        c0 = c0 ^ e5;
        let e6 = b1 ^ (!b2 & b3);
        c1 = c1 ^ e6;
        let e7 = b2 ^ (!b3 & b4);
        c2 = c2 ^ e7;
        let e8 = b3 ^ (!b4 & b0);
        c3 = c3 ^ e8;
        let e9 = b4 ^ (!b0 & b1);
        c4 = c4 ^ e9;
        let b0 = rotate(a1 ^ d1, 1, 63);
        let b1 = rotate(a7 ^ d2, 6, 58);
        let b2 = rotate(a13 ^ d3, 25, 39);
        let b3 = rotate(a19 ^ d4, 8, 56);
        let b4 = rotate(a20 ^ d0, 18, 46);
        let e10 = b0 ^ (!b1 & b2);
        c0 = c0 ^ e10;
        let e11 = b1 ^ (!b2 & b3);
        c1 = c1 ^ e11;
        let e12 = b2 ^ (!b3 & b4);
        c2 = c2 ^ e12;
        let e13 = b3 ^ (!b4 & b0);
        c3 = c3 ^ e13;
        let e14 = b4 ^ (!b0 & b1);
        c4 = c4 ^ e14;
        let b0 = rotate(a4 ^ d4, 27, 37);
        let b1 = rotate(a5 ^ d0, 36, 28);
        let b2 = rotate(a11 ^ d1, 10, 54);
        let b3 = rotate(a17 ^ d2, 15, 49);
        let b4 = rotate(a23 ^ d3, 56, 8);
        let e15 = b0 ^ (!b1 & b2);
        c0 = c0 ^ e15;
        let e16 = b1 ^ (!b2 & b3);
        c1 = c1 ^ e16;
        let e17 = b2 ^ (!b3 & b4);
        c2 = c2 ^ e17;
        let e18 = b3 ^ (!b4 & b0);
        c3 = c3 ^ e18;
        let e19 = b4 ^ (!b0 & b1);
        c4 = c4 ^ e19;
        let b0 = rotate(a2 ^ d2, 62, 2);
        let b1 = rotate(a8 ^ d3, 55, 9);
        let b2 = rotate(a14 ^ d4, 39, 25);
        let b3 = rotate(a15 ^ d0, 41, 23);
        let b4 = rotate(a21 ^ d1, 2, 62);
        let e20 = b0 ^ (!b1 & b2);
        c0 = c0 ^ e20;
        let e21 = b1 ^ (!b2 & b3);
        c1 = c1 ^ e21;
        let e22 = b2 ^ (!b3 & b4);
        c2 = c2 ^ e22;
        let e23 = b3 ^ (!b4 & b0);
        c3 = c3 ^ e23;
        let e24 = b4 ^ (!b0 & b1);
        c4 = c4 ^ e24;
        let d0 = c4 ^ rotate(c1, 1, 63);
        let d1 = c0 ^ rotate(c2, 1, 63);
        let d2 = c1 ^ rotate(c3, 1, 63);
        let d3 = c2 ^ rotate(c4, 1, 63);
        let d4 = c3 ^ rotate(c0, 1, 63);
        let b0 = e0 ^ d0;
        let b1 = rotate(e6 ^ d1, 44, 20);
        let b2 = rotate(e12 ^ d2, 43, 21);
        let b3 = rotate(e18 ^ d3, 21, 43);
        let b4 = rotate(e24 ^ d4, 14, 50);
        a0 = b0 ^ (!b1 & b2) ^ u64x4::splat(second);
        c0 = a0;
        a1 = b1 ^ (!b2 & b3);
        c1 = a1;
        a2 = b2 ^ (!b3 & b4);
        c2 = a2;
        a3 = b3 ^ (!b4 & b0);
        c3 = a3;
        a4 = b4 ^ (!b0 & b1);
        c4 = a4;
        let b0 = rotate(e3 ^ d3, 28, 36);
        let b1 = rotate(e9 ^ d4, 20, 44);
        let b2 = rotate(e10 ^ d0, 3, 61);
        let b3 = rotate(e16 ^ d1, 45, 19);
        let b4 = rotate(e22 ^ d2, 61, 3);
        a5 = b0 ^ (!b1 & b2);
        c0 = c0 ^ a5;
        a6 = b1 ^ (!b2 & b3);
        c1 = c1 ^ a6;
        a7 = b2 ^ (!b3 & b4);
        c2 = c2 ^ a7;
        a8 = b3 ^ (!b4 & b0);
        c3 = c3 ^ a8;
        a9 = b4 ^ (!b0 & b1);
        c4 = c4 ^ a9;
        let b0 = rotate(e1 ^ d1, 1, 63);
        let b1 = rotate(e7 ^ d2, 6, 58);
        let b2 = rotate(e13 ^ d3, 25, 39);
        let b3 = rotate(e19 ^ d4, 8, 56);
        let b4 = rotate(e20 ^ d0, 18, 46);
        a10 = b0 ^ (!b1 & b2);
        c0 = c0 ^ a10;
        a11 = b1 ^ (!b2 & b3);
        c1 = c1 ^ a11;
        a12 = b2 ^ (!b3 & b4);
        c2 = c2 ^ a12;
        a13 = b3 ^ (!b4 & b0);
        c3 = c3 ^ a13;
        a14 = b4 ^ (!b0 & b1);
        c4 = c4 ^ a14;
        let b0 = rotate(e4 ^ d4, 27, 37);
        let b1 = rotate(e5 ^ d0, 36, 28);
        let b2 = rotate(e11 ^ d1, 10, 54);
        let b3 = rotate(e17 ^ d2, 15, 49);
        let b4 = rotate(e23 ^ d3, 56, 8);
        a15 = b0 ^ (!b1 & b2);
        c0 = c0 ^ a15;
        a16 = b1 ^ (!b2 & b3);
        c1 = c1 ^ a16;
        a17 = b2 ^ (!b3 & b4);
        c2 = c2 ^ a17;
        a18 = b3 ^ (!b4 & b0);
        c3 = c3 ^ a18;
        a19 = b4 ^ (!b0 & b1);
        c4 = c4 ^ a19;
        let b0 = rotate(e2 ^ d2, 62, 2);
        let b1 = rotate(e8 ^ d3, 55, 9);
        let b2 = rotate(e14 ^ d4, 39, 25);
        let b3 = rotate(e15 ^ d0, 41, 23);
        let b4 = rotate(e21 ^ d1, 2, 62);
        a20 = b0 ^ (!b1 & b2);
        c0 = c0 ^ a20;
        a21 = b1 ^ (!b2 & b3);
        c1 = c1 ^ a21;
        a22 = b2 ^ (!b3 & b4);
        c2 = c2 ^ a22;
        a23 = b3 ^ (!b4 & b0);
        c3 = c3 ^ a23;
        a24 = b4 ^ (!b0 & b1);
        c4 = c4 ^ a24;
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

/// The most bytes that `keccak256_short` takes, and one for the end.
pub const SHORT: usize = 88;

/// Keccak-256 of four inputs that all have `length` bytes, fewer than `SHORT`. The bytes after them
/// have to be zeros.
pub fn keccak256_short(inputs: &[[u8; SHORT]; 4], length: usize) -> [[u8; 32]; 4] {
    let mut lanes = [[0u64; 4]; 25];
    let mut k = 0;
    while k < SHORT / 8 {
        let mut j = 0;
        while j < 4 {
            let mut word = [0u8; 8];
            word.copy_from_slice(&inputs[j][8 * k..8 * k + 8]);
            lanes[k][j] = u64::from_le_bytes(word);
            j += 1;
        }
        k += 1;
    }
    let end = 1u64 << (8 * (length % 8));
    let mut j = 0;
    while j < 4 {
        lanes[length / 8][j] ^= end;
        lanes[RATE / 8 - 1][j] = 1 << 63;
        j += 1;
    }
    permute_four(&mut lanes);
    let mut out = [[0u8; 32]; 4];
    j = 0;
    while j < 4 {
        k = 0;
        while k < 4 {
            out[j][8 * k..8 * k + 8].copy_from_slice(&lanes[k][j].to_le_bytes());
            k += 1;
        }
        j += 1;
    }
    out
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
        // Less than a block is left, and a block has a whole number of words.
        while data.len() - i >= 8 && self.at % 8 == 0 && self.at + 8 < RATE {
            let mut word = [0u8; 8];
            word.copy_from_slice(&data[i..i + 8]);
            self.state[self.at / 8] ^= u64::from_le_bytes(word);
            self.at += 8;
            i += 8;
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

    #[test]
    fn four_short_ones_give_the_same_hashes() {
        for length in 0..SHORT {
            let mut inputs = [[0u8; SHORT]; 4];
            for (j, input) in inputs.iter_mut().enumerate() {
                for (i, byte) in input[..length].iter_mut().enumerate() {
                    *byte = (i * 13 + j * 57) as u8;
                }
            }
            let hashes = keccak256_short(&inputs, length);
            for j in 0..4 {
                assert_eq!(hashes[j], keccak256(&inputs[j][..length]));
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
