// AES with keys of 128 and 256 bits, from FIPS 197, in counter mode.
//
// It works on eight blocks at once, where each of eight words has one bit of every
// byte, so nothing is looked up at a secret place. The substitution is the circuit
// by Boyar and Peralta, "A depth-16 circuit for the AES S-box".

const BLOCK: usize = 16;
/// How many bytes are worked on at once.
const BATCH: usize = 8 * BLOCK;

/// Bit `i` of every byte is in word `i`. In there, byte `j` of a block has the
/// bits `8 j` to `8 j + 7`, one for each block.
type Planes = [u128; 8];

/// The bytes 0, 4, 8 and 12 of each block.
const ROW: u128 = 0x000000ff_000000ff_000000ff_000000ff;

fn to_planes(bytes: &[u8; BATCH]) -> Planes {
    let mut out = [0u128; 8];
    let mut i = 0;
    while i < BATCH {
        let place = 8 * (i % BLOCK) + i / BLOCK;
        let mut bit = 0;
        while bit < 8 {
            out[bit] |= ((bytes[i] >> bit & 1) as u128) << place;
            bit += 1;
        }
        i += 1;
    }
    out
}

fn from_planes(planes: &Planes) -> [u8; BATCH] {
    let mut out = [0u8; BATCH];
    let mut i = 0;
    while i < BATCH {
        let place = 8 * (i % BLOCK) + i / BLOCK;
        let mut bit = 0;
        while bit < 8 {
            out[i] |= ((planes[bit] >> place & 1) as u8) << bit;
            bit += 1;
        }
        i += 1;
    }
    out
}

/// Puts every byte through the S-box.
fn substitute(q: &mut Planes) {
    let (x0, x1, x2, x3) = (q[7], q[6], q[5], q[4]);
    let (x4, x5, x6, x7) = (q[3], q[2], q[1], q[0]);

    let y14 = x3 ^ x5;
    let y13 = x0 ^ x6;
    let y9 = x0 ^ x3;
    let y8 = x0 ^ x5;
    let t0 = x1 ^ x2;
    let y1 = t0 ^ x7;
    let y4 = y1 ^ x3;
    let y12 = y13 ^ y14;
    let y2 = y1 ^ x0;
    let y5 = y1 ^ x6;
    let y3 = y5 ^ y8;
    let t1 = x4 ^ y12;
    let y15 = t1 ^ x5;
    let y20 = t1 ^ x1;
    let y6 = y15 ^ x7;
    let y10 = y15 ^ t0;
    let y11 = y20 ^ y9;
    let y7 = x7 ^ y11;
    let y17 = y10 ^ y11;
    let y19 = y10 ^ y8;
    let y16 = t0 ^ y11;
    let y21 = y13 ^ y16;
    let y18 = x0 ^ y16;

    let t2 = y12 & y15;
    let t4 = y3 & y6 ^ t2;
    let t6 = y4 & x7 ^ t2;
    let t7 = y13 & y16;
    let t9 = y5 & y1 ^ t7;
    let t11 = y2 & y7 ^ t7;
    let t12 = y9 & y11;
    let t14 = y14 & y17 ^ t12;
    let t16 = y8 & y10 ^ t12;
    let t21 = t4 ^ t14 ^ y20;
    let t22 = t6 ^ t16 ^ y19;
    let t23 = t9 ^ t14 ^ y21;
    let t24 = t11 ^ t16 ^ y18;
    let t25 = t21 ^ t22;
    let t26 = t21 & t23;
    let t27 = t24 ^ t26;
    let t29 = t25 & t27 ^ t22;
    let t30 = t23 ^ t24;
    let t31 = t22 ^ t26;
    let t33 = t31 & t30 ^ t24;
    let t34 = t23 ^ t33;
    let t35 = t27 ^ t33;
    let t36 = t24 & t35;
    let t37 = t36 ^ t34;
    let t38 = t27 ^ t36;
    let t39 = t29 & t38;
    let t40 = t25 ^ t39;
    let t41 = t40 ^ t37;
    let t42 = t29 ^ t33;
    let t43 = t29 ^ t40;
    let t44 = t33 ^ t37;
    let t45 = t42 ^ t41;

    let z0 = t44 & y15;
    let z1 = t37 & y6;
    let z2 = t33 & x7;
    let z3 = t43 & y16;
    let z4 = t40 & y1;
    let z5 = t29 & y7;
    let z6 = t42 & y11;
    let z7 = t45 & y17;
    let z8 = t41 & y10;
    let z9 = t44 & y12;
    let z10 = t37 & y3;
    let z11 = t33 & y4;
    let z12 = t43 & y13;
    let z13 = t40 & y5;
    let z14 = t29 & y2;
    let z15 = t42 & y9;
    let z16 = t45 & y14;
    let z17 = t41 & y8;

    let t46 = z15 ^ z16;
    let t47 = z10 ^ z11;
    let t48 = z5 ^ z13;
    let t49 = z9 ^ z10;
    let t50 = z2 ^ z12;
    let t51 = z2 ^ z5;
    let t52 = z7 ^ z8;
    let t53 = z0 ^ z3;
    let t54 = z6 ^ z7;
    let t55 = z16 ^ z17;
    let t56 = z12 ^ t48;
    let t57 = t50 ^ t53;
    let t58 = z4 ^ t46;
    let t59 = z3 ^ t54;
    let t60 = t46 ^ t57;
    let t61 = z14 ^ t57;
    let t62 = t52 ^ t58;
    let t63 = t49 ^ t58;
    let t64 = z4 ^ t59;
    let t65 = t61 ^ t62;
    let t66 = z1 ^ t63;
    let s3 = t53 ^ t66;
    q[7] = t59 ^ t63;
    q[6] = t64 ^ !s3;
    q[5] = t55 ^ !(t64 ^ t65);
    q[4] = s3;
    q[3] = t51 ^ t66;
    q[2] = t47 ^ t65;
    q[1] = t56 ^ !t62;
    q[0] = t48 ^ !t60;
}

/// Turns row `r` of each block by `r` columns.
fn shift_rows(q: &mut Planes) {
    for plane in q.iter_mut() {
        let x = *plane;
        *plane = x & ROW
            | x.rotate_right(32) & ROW << 8
            | x.rotate_right(64) & ROW << 16
            | x.rotate_right(96) & ROW << 24;
    }
}

/// The next byte of each column in the place of each, around in a circle.
fn next_row(x: u128) -> u128 {
    x >> 8 & !(ROW << 24) | (x & ROW) << 24
}

fn mix_columns(q: &mut Planes) {
    let old = *q;
    let mut sums = [0u128; 8];
    let mut i = 0;
    while i < 8 {
        sums[i] = old[i] ^ next_row(old[i]);
        i += 1;
    }
    i = 0;
    while i < 8 {
        // Twice a byte is the byte shifted, less the polynomial if it overflows.
        let mut twice = if i == 0 { sums[7] } else { sums[i - 1] };
        if i == 1 || i == 3 || i == 4 {
            twice ^= sums[7];
        }
        let next = next_row(old[i]);
        let after = next_row(next);
        q[i] = twice ^ next ^ after ^ next_row(after);
        i += 1;
    }
}

fn add_key(q: &mut Planes, key: &Planes) {
    let mut i = 0;
    while i < 8 {
        q[i] ^= key[i];
        i += 1;
    }
}

#[derive(Clone, Debug)]
pub struct Aes {
    /// One for each round, and one before them.
    keys: Vec<Planes>,
}

fn substitute_word(word: [u8; 4]) -> [u8; 4] {
    let mut bytes = [0u8; BATCH];
    bytes[..4].copy_from_slice(&word);
    let mut planes = to_planes(&bytes);
    substitute(&mut planes);
    let bytes = from_planes(&planes);
    [bytes[0], bytes[1], bytes[2], bytes[3]]
}

impl Aes {
    /// Takes a key of 16 or 32 bytes.
    pub fn new(key: &[u8]) -> Aes {
        let size = if key.len() < 32 { 4 } else { 8 };
        let rounds = size + 6;
        let mut words: Vec<[u8; 4]> = Vec::with_capacity(4 * (rounds + 1));
        let mut constant = 1u8;
        let mut i = 0;
        while i < 4 * (rounds + 1) {
            let mut word = [0u8; 4];
            if i < size {
                word.copy_from_slice(&key[4 * i..4 * i + 4]);
            } else {
                let mut last = words[i - 1];
                if i % size == 0 {
                    last = substitute_word([last[1], last[2], last[3], last[0]]);
                    last[0] ^= constant;
                    // These are public.
                    constant = constant << 1 ^ if constant >= 0x80 { 0x1b } else { 0 };
                } else if size == 8 && i % size == 4 {
                    last = substitute_word(last);
                }
                let mut j = 0;
                while j < 4 {
                    word[j] = words[i - size][j] ^ last[j];
                    j += 1;
                }
            }
            words.push(word);
            i += 1;
        }
        let mut keys = Vec::with_capacity(rounds + 1);
        for round in words.chunks(4) {
            let mut bytes = [0u8; BATCH];
            let mut j = 0;
            while j < BATCH {
                bytes[j] = round[j % BLOCK / 4][j % 4];
                j += 1;
            }
            keys.push(to_planes(&bytes));
        }
        Aes { keys }
    }

    fn encrypt_batch(&self, bytes: &[u8; BATCH]) -> [u8; BATCH] {
        let mut q = to_planes(bytes);
        let last = self.keys.len() - 1;
        add_key(&mut q, &self.keys[0]);
        let mut round = 1;
        while round <= last {
            substitute(&mut q);
            shift_rows(&mut q);
            if round < last {
                mix_columns(&mut q);
            }
            add_key(&mut q, &self.keys[round]);
            round += 1;
        }
        from_planes(&q)
    }

    pub fn encrypt(&self, block: &[u8; BLOCK]) -> [u8; BLOCK] {
        let mut bytes = [0u8; BATCH];
        bytes[..BLOCK].copy_from_slice(block);
        let bytes = self.encrypt_batch(&bytes);
        let mut out = [0u8; BLOCK];
        out.copy_from_slice(&bytes[..BLOCK]);
        out
    }
}

/// A stream of AES in counter mode, which both encrypts and decrypts.
#[derive(Clone, Debug)]
pub struct Stream {
    aes: Aes,
    counter: u128,
    /// What comes next in the stream, from `used` on.
    ready: [u8; BATCH],
    used: usize,
}

impl Stream {
    pub fn new(key: &[u8], start: &[u8; BLOCK]) -> Stream {
        Stream::with(Aes::new(key), start)
    }

    pub fn with(aes: Aes, start: &[u8; BLOCK]) -> Stream {
        Stream {
            aes,
            counter: u128::from_be_bytes(*start),
            ready: [0; BATCH],
            used: BATCH,
        }
    }

    pub fn apply(&mut self, data: &mut [u8]) {
        for byte in data.iter_mut() {
            if self.used == BATCH {
                let mut blocks = [0u8; BATCH];
                for block in blocks.chunks_mut(BLOCK) {
                    block.copy_from_slice(&self.counter.to_be_bytes());
                    self.counter = self.counter.wrapping_add(1);
                }
                self.ready = self.aes.encrypt_batch(&blocks);
                self.used = 0;
            }
            *byte ^= self.ready[self.used];
            self.used += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counting(count: u8) -> Vec<u8> {
        (0..count).collect()
    }

    /// The examples of FIPS 197, appendix C.
    #[test]
    fn known_blocks() {
        let mut text = [0u8; 16];
        for i in 0..16 {
            text[i] = 0x11 * i as u8;
        }
        assert_eq!(
            Aes::new(&counting(16)).encrypt(&text),
            [
                0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
                0xc5, 0x5a
            ]
        );
        assert_eq!(
            Aes::new(&counting(32)).encrypt(&text),
            [
                0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49,
                0x60, 0x89
            ]
        );
    }

    /// The start of the example F.5.5 of NIST SP 800-38A, whole and in parts.
    #[test]
    fn known_stream() {
        let key = [
            0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d,
            0x77, 0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3,
            0x09, 0x14, 0xdf, 0xf4,
        ];
        let start: [u8; 16] = std::array::from_fn(|i| 0xf0 + i as u8);
        let mut text = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a,
        ];
        Stream::new(&key, &start).apply(&mut text);
        assert_eq!(
            text,
            [
                0x60, 0x1e, 0xc3, 0x13, 0x77, 0x57, 0x89, 0xa5, 0xb7, 0xa7, 0xf5, 0x04, 0xbb, 0xf3,
                0xd2, 0x28
            ]
        );
        let mut whole = vec![0u8; 1000];
        Stream::new(&key, &start).apply(&mut whole);
        let mut parts = vec![0u8; 1000];
        let mut stream = Stream::new(&key, &start);
        for part in parts.chunks_mut(37) {
            stream.apply(part);
        }
        assert_eq!(whole, parts);
    }
}
