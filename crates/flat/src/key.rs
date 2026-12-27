// The name of an account or a slot: 16 bytes that a secret makes from the hashes of its address
// and its number. Anybody can look for two hashes that begin alike, but not for two names that
// are the same, as long as nobody knows the secret. This is SipHash-2-4 with 128 bits, by
// Jean-Philippe Aumasson and Daniel J. Bernstein.

/// The first half says on which page of the file something is.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Key {
    pub(crate) high: u64,
    pub(crate) low: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Secret {
    pub(crate) first: u64,
    pub(crate) second: u64,
}

struct Sip {
    a: u64,
    b: u64,
    c: u64,
    d: u64,
}

impl Sip {
    fn round(&mut self) {
        self.a = self.a.wrapping_add(self.b);
        self.b = self.b.rotate_left(13) ^ self.a;
        self.a = self.a.rotate_left(32);
        self.c = self.c.wrapping_add(self.d);
        self.d = self.d.rotate_left(16) ^ self.c;
        self.a = self.a.wrapping_add(self.d);
        self.d = self.d.rotate_left(21) ^ self.a;
        self.c = self.c.wrapping_add(self.b);
        self.b = self.b.rotate_left(17) ^ self.c;
        self.c = self.c.rotate_left(32);
    }

    fn take(&mut self, word: u64) {
        self.d ^= word;
        self.round();
        self.round();
        self.a ^= word;
    }

    fn end(&mut self) -> u64 {
        for _ in 0..4 {
            self.round();
        }
        self.a ^ self.b ^ self.c ^ self.d
    }
}

pub(crate) fn u64_at(bytes: &[u8], at: usize) -> u64 {
    let mut word = [0; 8];
    word.copy_from_slice(&bytes[at..at + 8]);
    u64::from_le_bytes(word)
}

impl Key {
    /// The name for these parts, one after another.
    pub(crate) fn of(secret: &Secret, parts: &[&[u8]]) -> Key {
        let mut sip = Sip {
            a: secret.first ^ 0x736f_6d65_7073_6575,
            b: secret.second ^ 0x646f_7261_6e64_6f6d ^ 0xee,
            c: secret.first ^ 0x6c79_6765_6e65_7261,
            d: secret.second ^ 0x7465_6462_7974_6573,
        };
        let mut length: u64 = 0;
        let mut word = [0; 8];
        for part in parts {
            for byte in *part {
                word[(length % 8) as usize] = *byte;
                length += 1;
                if length % 8 == 0 {
                    sip.take(u64::from_le_bytes(word));
                    word = [0; 8];
                }
            }
        }
        word[7] = length as u8;
        sip.take(u64::from_le_bytes(word));
        sip.c ^= 0xee;
        let high = sip.end();
        sip.b ^= 0xdd;
        let low = sip.end();
        Key { high, low }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// From `vectors.h` of the authors' own program: the key and the text are 0, 1, 2 and so on.
    #[test]
    fn is_siphash() {
        let secret = Secret {
            first: 0x0706_0504_0302_0100,
            second: 0x0f0e_0d0c_0b0a_0908,
        };
        let text: Vec<u8> = (0..64).collect();
        let wanted = [
            (0, "a3817f04ba25a8e66df67214c7550293"),
            (1, "da87c1d86b99af44347659119b22fc45"),
            (32, "7c3956ca5eeafc3e363e9d556546eb68"),
            (63, "5150d1772f50834a503e069a973fbd7c"),
        ];
        for (length, hex) in wanted {
            for middle in [0, length / 2, length] {
                let key = Key::of(&secret, &[&text[..middle], &text[middle..length]]);
                let mut out = String::new();
                for byte in key.high.to_le_bytes().iter().chain(&key.low.to_le_bytes()) {
                    out.push_str(&format!("{byte:02x}"));
                }
                assert_eq!(out, hex);
            }
        }
    }
}
