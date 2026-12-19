// A signature from a transaction of the test network hegota-devnet-0, and
// changed copies of it.

use sphincs::{MESSAGE_SIZE, PUBLIC_KEY_SIZE, SIGNATURE_SIZE, verify};

/// The public key, the message, and then the signature.
const TEXT: &str = include_str!("signature.txt");

fn bytes(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for at in (0..text.len()).step_by(2) {
        out.push(u8::from_str_radix(&text[at..at + 2], 16).unwrap());
    }
    out
}

fn signature() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut lines = TEXT.lines();
    let key = bytes(lines.next().unwrap());
    let mut message = bytes(lines.next().unwrap());
    message.resize(MESSAGE_SIZE, 0);
    let rest: String = lines.collect();
    (key, message, bytes(&rest))
}

#[test]
fn takes_the_signature() {
    let (key, message, signature) = signature();
    assert_eq!(key.len(), PUBLIC_KEY_SIZE);
    assert_eq!(signature.len(), SIGNATURE_SIZE);
    assert!(verify(&key, &message, &signature));
}

#[test]
fn refuses_any_change() {
    let (key, message, signature) = signature();
    for at in 0..key.len() {
        let mut changed = key.clone();
        changed[at] ^= 1;
        assert!(!verify(&changed, &message, &signature), "key, byte {at}");
    }
    for at in 0..message.len() {
        let mut changed = message.clone();
        changed[at] ^= 0x80;
        assert!(!verify(&key, &changed, &signature), "message, byte {at}");
    }
    for at in 0..signature.len() {
        let mut changed = signature.clone();
        changed[at] ^= 1 << (at % 8);
        assert!(!verify(&key, &message, &changed), "byte {at}");
    }
}

#[test]
fn refuses_other_sizes() {
    let (key, message, signature) = signature();
    assert!(!verify(&key, &message, &signature[1..]));
    assert!(!verify(&key[1..], &message, &signature));
    assert!(!verify(&key, &message, &[]));
    assert!(!verify(&[], &[], &[]));
}
