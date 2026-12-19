// SHAKE256, against what FIPS 202's own examples and Python's hashlib give.

use hashes::shake256;

fn hex(bytes: &[u8]) -> String {
    let mut out = String::new();
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

#[test]
fn gives_the_known_bytes() {
    check(
        0,
        "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200",
    );
    check(
        3,
        "714501167ead924ea87e422993eea1e67df0ead7b93140c1109470fb66d50aaa",
    );
    check(
        135,
        "c45dae624ad8a2f5aa7bac9d7557737fd91c96eedb70a6be5574d57a844eade07f4056bf081a1098",
    );
    check(
        136,
        "b7ff4073b3f5a8eabd6e17705ca7f6761a31058f9df781a6a47e3a3063b9d67a757e8dbf043dac48",
    );
    check(
        137,
        "01d90952c642a5eb2a8fc9d713f843a45d7ac05132dddcb2efc9bebc27e37bcbe42130c36f354025",
    );
    check(
        500,
        "20a1c001eb6aee7535706c02dbe70f2a39d87d3fda665f89706bea621102565795a44c9347d59b0c",
    );
    // More than one block of output.
    let long = shake256(&[], 300);
    assert_eq!(hex(&long[128..144]), "f3d122109e3b1fdd943b6aec468a2d62");
    assert_eq!(
        hex(&long[268..]),
        "73cdcd0fab882c45755feb3aed96d477ff96390bf9a66d1368b208e21f7c10d0"
    );
    assert!(shake256(&[1], 0).is_empty());
}

/// Hashes the bytes 0, 1, 2 and so on up to 250, and then from 0 again.
fn check(size: usize, expected: &str) {
    let mut data = Vec::new();
    for i in 0..size {
        data.push((i % 251) as u8);
    }
    assert_eq!(hex(&shake256(&data, expected.len() / 2)), expected);
}
