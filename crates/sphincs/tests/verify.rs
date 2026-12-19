// A signature in each version of the scheme, and changed copies of them.

use sphincs::{BITS_144, BITS_160, Scheme};

/// The public key, the message, and then the signature. This one is from a
/// transaction of the test network hegota-devnet-0.
const TEXT_144: &str = include_str!("signature144.txt");
/// From EIP-8141's own example of a transaction with two signatures.
const TEXT_160: &str = include_str!("signature160.txt");

fn bytes(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for at in (0..text.len()).step_by(2) {
        out.push(u8::from_str_radix(&text[at..at + 2], 16).unwrap());
    }
    out
}

fn signature(scheme: &Scheme, text: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut lines = text.lines();
    let key = bytes(lines.next().unwrap());
    let mut message = bytes(lines.next().unwrap());
    message.resize(scheme.message_size(), 0);
    let rest: String = lines.collect();
    (key, message, bytes(&rest))
}

const ALL: [(Scheme, &str); 2] = [(BITS_144, TEXT_144), (BITS_160, TEXT_160)];

#[test]
fn has_the_right_sizes() {
    assert_eq!((BITS_144.key_size(), BITS_144.signature_size()), (36, 5646));
    assert_eq!((BITS_160.key_size(), BITS_160.signature_size()), (40, 6772));
}

#[test]
fn takes_the_signature() {
    for (scheme, text) in ALL {
        let (key, message, signature) = signature(&scheme, text);
        assert!(scheme.verify(&key, &message, &signature));
    }
}

#[test]
fn refuses_any_change() {
    for (scheme, text) in ALL {
        let (key, message, signature) = signature(&scheme, text);
        for at in 0..key.len() {
            let mut changed = key.clone();
            changed[at] ^= 1;
            assert!(!scheme.verify(&changed, &message, &signature), "key, {at}");
        }
        for at in 0..message.len() {
            let mut changed = message.clone();
            changed[at] ^= 0x80;
            assert!(!scheme.verify(&key, &changed, &signature), "message, {at}");
        }
        for at in 0..signature.len() {
            let mut changed = signature.clone();
            changed[at] ^= 1 << (at % 8);
            assert!(!scheme.verify(&key, &message, &changed), "{at}");
        }
    }
}

#[test]
fn refuses_other_sizes() {
    for (scheme, text) in ALL {
        let (key, message, signature) = signature(&scheme, text);
        assert!(!scheme.verify(&key, &message, &signature[1..]));
        assert!(!scheme.verify(&key[1..], &message, &signature));
        assert!(!scheme.verify(&key, &message, &[]));
        assert!(!scheme.verify(&[], &[], &[]));
    }
}
