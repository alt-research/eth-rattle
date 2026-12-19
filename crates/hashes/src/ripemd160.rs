// RIPEMD-160.

const LEFT_WORDS: [usize; 80] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5,
    2, 14, 11, 8, 3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12, 1, 9, 11, 10, 0, 8, 12, 4,
    13, 3, 7, 15, 14, 5, 6, 2, 4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
];
const RIGHT_WORDS: [usize; 80] = [
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12, 6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12,
    4, 9, 1, 2, 15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13, 8, 6, 4, 1, 3, 11, 15, 0, 5,
    12, 2, 13, 9, 7, 10, 14, 12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
];
const LEFT_SHIFTS: [u32; 80] = [
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8, 7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15,
    9, 11, 7, 13, 12, 11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5, 11, 12, 14, 15, 14,
    15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12, 9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
];
const RIGHT_SHIFTS: [u32; 80] = [
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6, 9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12,
    7, 6, 15, 13, 11, 9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5, 15, 5, 8, 11, 14, 14,
    6, 14, 6, 9, 12, 9, 12, 5, 15, 8, 8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
];
const LEFT_CONSTANTS: [u32; 5] = [0x00000000, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e];
const RIGHT_CONSTANTS: [u32; 5] = [0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0x00000000];

fn mix(group: usize, x: u32, y: u32, z: u32) -> u32 {
    if group == 0 {
        x ^ y ^ z
    } else if group == 1 {
        (x & y) | (!x & z)
    } else if group == 2 {
        (x | !y) ^ z
    } else if group == 3 {
        (x & z) | (y & !z)
    } else {
        x ^ (y | !z)
    }
}

fn step(v: &mut [u32; 5], group: usize, word: u32, constant: u32, shift: u32) {
    let sum = v[0]
        .wrapping_add(mix(group, v[1], v[2], v[3]))
        .wrapping_add(word)
        .wrapping_add(constant)
        .rotate_left(shift)
        .wrapping_add(v[4]);
    *v = [v[4], sum, v[1], v[2].rotate_left(10), v[3]];
}

fn compress(state: &mut [u32; 5], block: &[u8]) {
    let mut words = [0u32; 16];
    let mut i = 0;
    while i < 16 {
        words[i] = block[4 * i] as u32
            | (block[4 * i + 1] as u32) << 8
            | (block[4 * i + 2] as u32) << 16
            | (block[4 * i + 3] as u32) << 24;
        i += 1;
    }
    let mut left = *state;
    let mut right = *state;
    i = 0;
    while i < 80 {
        let group = i / 16;
        step(
            &mut left,
            group,
            words[LEFT_WORDS[i]],
            LEFT_CONSTANTS[group],
            LEFT_SHIFTS[i],
        );
        step(
            &mut right,
            4 - group,
            words[RIGHT_WORDS[i]],
            RIGHT_CONSTANTS[group],
            RIGHT_SHIFTS[i],
        );
        i += 1;
    }
    *state = [
        state[1].wrapping_add(left[2]).wrapping_add(right[3]),
        state[2].wrapping_add(left[3]).wrapping_add(right[4]),
        state[3].wrapping_add(left[4]).wrapping_add(right[0]),
        state[4].wrapping_add(left[0]).wrapping_add(right[1]),
        state[0].wrapping_add(left[1]).wrapping_add(right[2]),
    ];
}

pub fn ripemd160(data: &[u8]) -> [u8; 20] {
    let mut state = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    let mut at = 0;
    while data.len() - at >= 64 {
        compress(&mut state, &data[at..at + 64]);
        at += 64;
    }
    let mut tail = [0u8; 128];
    let mut n = 0;
    while at + n < data.len() {
        tail[n] = data[at + n];
        n += 1;
    }
    tail[n] = 0x80;
    let end = if n < 56 { 64 } else { 128 };
    let bits = (data.len() as u64).wrapping_mul(8);
    let mut i = 0;
    while i < 8 {
        tail[end - 8 + i] = (bits >> (8 * i)) as u8;
        i += 1;
    }
    compress(&mut state, &tail[..64]);
    if end == 128 {
        compress(&mut state, &tail[64..]);
    }
    let mut out = [0u8; 20];
    i = 0;
    while i < 20 {
        out[i] = (state[i / 4] >> (8 * (i % 4))) as u8;
        i += 1;
    }
    out
}
