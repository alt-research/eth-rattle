// SHA-1. It is broken, and here only since the start of a WebSocket wants it, where
// nothing depends on that.

pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut state: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    let mut input = data.to_vec();
    input.push(0x80);
    while input.len() % 64 != 56 {
        input.push(0);
    }
    input.extend_from_slice(&(8 * data.len() as u64).to_be_bytes());
    let mut at = 0;
    while at < input.len() {
        add_block(&mut state, &input[at..at + 64]);
        at += 64;
    }
    let mut out = [0u8; 20];
    let mut i = 0;
    while i < 5 {
        out[4 * i..4 * i + 4].copy_from_slice(&state[i].to_be_bytes());
        i += 1;
    }
    out
}

fn add_block(state: &mut [u32; 5], block: &[u8]) {
    let mut words = [0u32; 80];
    let mut i = 0;
    while i < 80 {
        words[i] = if i < 16 {
            let mut word = [0u8; 4];
            word.copy_from_slice(&block[4 * i..4 * i + 4]);
            u32::from_be_bytes(word)
        } else {
            (words[i - 3] ^ words[i - 8] ^ words[i - 14] ^ words[i - 16]).rotate_left(1)
        };
        i += 1;
    }
    let [mut a, mut b, mut c, mut d, mut e] = *state;
    i = 0;
    while i < 80 {
        let (mixed, constant) = if i < 20 {
            ((b & c) | (!b & d), 0x5a827999)
        } else if i < 40 {
            (b ^ c ^ d, 0x6ed9eba1)
        } else if i < 60 {
            ((b & c) | (b & d) | (c & d), 0x8f1bbcdc)
        } else {
            (b ^ c ^ d, 0xca62c1d6u32)
        };
        let next = a
            .rotate_left(5)
            .wrapping_add(mixed)
            .wrapping_add(e)
            .wrapping_add(constant)
            .wrapping_add(words[i]);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = next;
        i += 1;
    }
    let found = [a, b, c, d, e];
    i = 0;
    while i < 5 {
        state[i] = state[i].wrapping_add(found[i]);
        i += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::sha1;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    /// From FIPS 180 and RFC 3174.
    #[test]
    fn known_hashes() {
        for (text, hash) in [
            ("", "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
            ("abc", "a9993e364706816aba3e25717850c26c9cd0d89d"),
            (
                "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "84983e441c3bd26ebaae4aa1f95129e5e54670f1",
            ),
        ] {
            assert_eq!(hex(&sha1(text.as_bytes())), hash);
        }
        let many = vec![b'a'; 1_000_000];
        assert_eq!(
            hex(&sha1(&many)),
            "34aa973cd4c4daa4f61eeb2bdbad27316534016f"
        );
    }
}
