// AES with a code for authenticity (GCM), from NIST SP 800-38D, with keys of 128
// bits.

use crate::aes::{Aes, Stream};
use crate::rlpx::is_same;

const BLOCK: usize = 16;

/// The multiples of the key for the code: it times x^0, x^1 and so on, in the field
/// whose first bit stands for x^0.
struct Powers([u128; 128]);

impl Powers {
    fn new(key: u128) -> Powers {
        let mut out = [0u128; 128];
        let mut power = key;
        for item in out.iter_mut() {
            *item = power;
            // The last bit would become x^128, which is x^7 + x^2 + x + 1.
            let over = 0u128.wrapping_sub(power & 1);
            power = power >> 1 ^ over & (0xe1 << 120);
        }
        Powers(out)
    }

    /// Multiplies with the key, in a time that doesn't depend on the number.
    fn times(&self, number: u128) -> u128 {
        let mut out = 0;
        let mut rest = number;
        for power in &self.0 {
            out ^= power & 0u128.wrapping_sub(rest >> 127);
            rest <<= 1;
        }
        out
    }

    /// Takes data into the code, filled up with zeros to whole blocks.
    fn absorb(&self, code: u128, data: &[u8]) -> u128 {
        let mut code = code;
        for part in data.chunks(BLOCK) {
            let mut block = [0u8; BLOCK];
            block[..part.len()].copy_from_slice(part);
            code = self.times(code ^ u128::from_be_bytes(block));
        }
        code
    }
}

/// The stream for the data, and the block before it, which hides the code.
fn start(aes: &Aes, nonce: &[u8; 12]) -> (Stream, [u8; BLOCK]) {
    let mut counter = [0u8; BLOCK];
    counter[..12].copy_from_slice(nonce);
    counter[15] = 1;
    let mut stream = Stream::with(aes.clone(), &counter);
    let mut first = [0u8; BLOCK];
    stream.apply(&mut first);
    (stream, first)
}

fn code(aes: &Aes, first: &[u8; BLOCK], beside: &[u8], sealed: &[u8]) -> [u8; BLOCK] {
    let powers = Powers::new(u128::from_be_bytes(aes.encrypt(&[0; BLOCK])));
    let sum = powers.absorb(powers.absorb(0, beside), sealed);
    let sizes = ((beside.len() as u128 * 8) << 64) | (sealed.len() as u128 * 8);
    let sum = powers.times(sum ^ sizes);
    (sum ^ u128::from_be_bytes(*first)).to_be_bytes()
}

/// Encrypts a text and puts a code after it, which is also for what is `beside` it.
/// A nonce must not come again with the same key.
pub fn seal(key: &[u8; 16], nonce: &[u8; 12], beside: &[u8], text: &[u8]) -> Vec<u8> {
    let aes = Aes::new(key);
    let (mut stream, first) = start(&aes, nonce);
    let mut out = text.to_vec();
    stream.apply(&mut out);
    let code = code(&aes, &first, beside, &out);
    out.extend_from_slice(&code);
    out
}

/// Gives the text back if its code is right.
pub fn open(key: &[u8; 16], nonce: &[u8; 12], beside: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    if sealed.len() < BLOCK {
        return None;
    }
    let (data, found) = sealed.split_at(sealed.len() - BLOCK);
    let aes = Aes::new(key);
    let (mut stream, first) = start(&aes, nonce);
    if !is_same(&code(&aes, &first, beside, data), found) {
        return None;
    }
    let mut out = data.to_vec();
    stream.apply(&mut out);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::tests::bytes;

    /// The test cases 1, 2 and 4 of the proposal for GCM by McGrew and Viega, and
    /// the one of the specification of Node Discovery v5.
    #[test]
    fn known_texts() {
        let cases = [
            (
                "00000000000000000000000000000000",
                "000000000000000000000000",
                "",
                "",
                "58e2fccefa7e3061367f1d57a4e7455a",
            ),
            (
                "00000000000000000000000000000000",
                "000000000000000000000000",
                "",
                "00000000000000000000000000000000",
                "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf",
            ),
            (
                "feffe9928665731c6d6a8f9467308308",
                "cafebabefacedbaddecaf888",
                "feedfacedeadbeeffeedfacedeadbeefabaddad2",
                "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
                 1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
                "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e\
                 21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091\
                 5bc94fbc3221a5db94fae95ae7121a47",
            ),
            (
                "9f2d77db7004bf8a1a85107ac686990b",
                "27b5af763c446acd2749fe8e",
                "93a7400fa0d6a694ebc24d5cf570f65d04215b6ac00757875e3f3a5f42107903",
                "01c20101",
                "a5d12a2d94b8ccb3ba55558229867dc13bfa3648",
            ),
        ];
        for (key, nonce, beside, text, sealed) in cases {
            let key = bytes(key).try_into().unwrap();
            let nonce = bytes(nonce).try_into().unwrap();
            let (beside, text, mut sealed) = (bytes(beside), bytes(text), bytes(sealed));
            assert_eq!(seal(&key, &nonce, &beside, &text), sealed);
            assert_eq!(open(&key, &nonce, &beside, &sealed), Some(text));
            for at in 0..sealed.len() {
                sealed[at] ^= 4;
                assert_eq!(open(&key, &nonce, &beside, &sealed), None);
                sealed[at] ^= 4;
            }
        }
    }
}
