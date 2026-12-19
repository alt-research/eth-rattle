// ECDSA signatures on secp256k1, with the recovery of the key from them, and
// secrets that two keys share.

use crate::field::{Arithmetic, FE_ZERO, Fe, Field, from_be_bytes};
use crate::point::{Affine, Curve, Jacobian};

const P: Fe = [
    0xfffffffefffffc2f,
    0xffffffffffffffff,
    0xffffffffffffffff,
    0xffffffffffffffff,
    0,
    0,
];
const N: Fe = [
    0xbfd25e8cd0364141,
    0xbaaedce6af48a03b,
    0xfffffffffffffffe,
    0xffffffffffffffff,
    0,
    0,
];
const G_X: Fe = [
    0x59f2815b16f81798,
    0x029bfcdb2dce28d9,
    0x55a06295ce870b07,
    0x79be667ef9dcbbac,
    0,
    0,
];
const G_Y: Fe = [
    0x9c47d08ffb10d4b8,
    0xfd17b448a6855419,
    0x5da4fbfc0e1108a8,
    0x483ada7726a3c465,
    0,
    0,
];

/// Whether `s` is at most half of the group's order, as a transaction's must
/// be.
pub fn is_low_s(s: &[u8; 32]) -> bool {
    let scalars = Field::new(4, N);
    match scalars.read(s) {
        Some(value) => !scalars.is_large(&value),
        None => false,
    }
}

fn curve(field: &Field) -> Curve<'_, Field> {
    Curve {
        field,
        a: FE_ZERO,
        b: field.small(7),
    }
}

/// The public key, as x and y, whose signature of `hash` is `r` and `s`.
///
/// `odd` is the parity of the y coordinate of the signature's point. Its x
/// coordinate is taken to be `r`, as Ethereum has no way to say otherwise.
pub fn recover(hash: &[u8; 32], r: &[u8; 32], s: &[u8; 32], odd: bool) -> Option<[u8; 64]> {
    let scalars = Field::new(4, N);
    let field = Field::new(4, P);
    let r_scalar = scalars.read(r)?;
    let s_scalar = scalars.read(s)?;
    if r_scalar == FE_ZERO || s_scalar == FE_ZERO {
        return None;
    }
    let curve = curve(&field);
    let x = field.read(r)?;
    let mut y = field.sqrt(&curve.right_side(&x))?;
    if field.is_odd(&y) != odd {
        y = field.neg(&y);
    }
    let point = curve.jacobian(&Some((x, y)));
    let generator = curve.jacobian(&Some((field.reduced(&G_X), field.reduced(&G_Y))));

    // The key is (s R - h G) / r.
    let inverse = scalars.invert(&r_scalar);
    let hash_scalar = scalars.reduced(&from_be_bytes(hash));
    let u1 = scalars.value(&scalars.neg(&scalars.mul(&hash_scalar, &inverse)));
    let u2 = scalars.value(&scalars.mul(&s_scalar, &inverse));
    let key = curve.mul_two(&generator, &u1, &point, &u2);
    let (key_x, key_y) = curve.affine(&key)?;
    let mut out = [0u8; 64];
    field.write(&key_x, &mut out[..32]);
    field.write(&key_y, &mut out[32..]);
    Some(out)
}

/// A secret number times a point. The secret is split in two random parts, so
/// that the time says nothing about it.
fn multiply(
    curve: &Curve<Field>,
    scalars: &Field,
    point: &Jacobian<Fe>,
    secret: &Fe,
    random: &[u8; 32],
) -> Affine<Fe> {
    let one = scalars.reduced(&from_be_bytes(random));
    let other = scalars.sub(secret, &one);
    let one = curve.mul(point, &scalars.value(&one)[..4]);
    let other = curve.mul(point, &scalars.value(&other)[..4]);
    curve.affine(&curve.add(&one, &other))
}

/// Reads a secret key, which is a number from 1 to the group's order.
fn read_secret(scalars: &Field, secret: &[u8; 32]) -> Option<Fe> {
    let secret = scalars.read(secret)?;
    if secret == FE_ZERO {
        None
    } else {
        Some(secret)
    }
}

/// The public key, as x and y, of a secret one.
pub fn public_key(secret: &[u8; 32], random: &[u8; 32]) -> Option<[u8; 64]> {
    let scalars = Field::new(4, N);
    let field = Field::new(4, P);
    let curve = curve(&field);
    let secret = read_secret(&scalars, secret)?;
    let generator = curve.jacobian(&Some((field.reduced(&G_X), field.reduced(&G_Y))));
    let (x, y) = multiply(&curve, &scalars, &generator, &secret, random)?;
    let mut out = [0u8; 64];
    field.write(&x, &mut out[..32]);
    field.write(&y, &mut out[32..]);
    Some(out)
}

/// What both can compute who have one of the two secret keys: the x coordinate
/// of their product with the generator.
pub fn shared_secret(secret: &[u8; 32], public: &[u8; 64], random: &[u8; 32]) -> Option<[u8; 32]> {
    let scalars = Field::new(4, N);
    let field = Field::new(4, P);
    let curve = curve(&field);
    let secret = read_secret(&scalars, secret)?;
    let x = field.read(&public[..32])?;
    let y = field.read(&public[32..])?;
    if !curve.contains(&x, &y) {
        return None;
    }
    let point = curve.jacobian(&Some((x, y)));
    let (x, _) = multiply(&curve, &scalars, &point, &secret, random)?;
    let mut out = [0u8; 32];
    field.write(&x, &mut out);
    Some(out)
}

/// A signature from which `recover` can find the key.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Signature {
    pub r: [u8; 32],
    pub s: [u8; 32],
    pub odd: bool,
}

/// Signs a hash. `nonce` has to be a new secret number for each hash. With one in
/// 2^127 of them this gives nothing.
pub fn sign(
    hash: &[u8; 32],
    secret: &[u8; 32],
    nonce: &[u8; 32],
    random: &[u8; 32],
) -> Option<Signature> {
    let scalars = Field::new(4, N);
    let field = Field::new(4, P);
    let curve = curve(&field);
    let secret = read_secret(&scalars, secret)?;
    let nonce = read_secret(&scalars, nonce)?;
    let generator = curve.jacobian(&Some((field.reduced(&G_X), field.reduced(&G_Y))));
    let (x, y) = multiply(&curve, &scalars, &generator, &nonce, random)?;
    let mut r = [0u8; 32];
    field.write(&x, &mut r);
    let r_scalar = read_secret(&scalars, &r)?;

    let hash_scalar = scalars.reduced(&from_be_bytes(hash));
    let sum = scalars.add(&hash_scalar, &scalars.mul(&r_scalar, &secret));
    let mut s_scalar = scalars.mul(&sum, &scalars.invert(&nonce));
    if s_scalar == FE_ZERO {
        return None;
    }
    let mut odd = field.is_odd(&y);
    if scalars.is_large(&s_scalar) {
        s_scalar = scalars.neg(&s_scalar);
        odd = !odd;
    }
    let mut s = [0u8; 32];
    scalars.write(&s_scalar, &mut s);
    Some(Signature { r, s, odd })
}

/// A public key as x and y, from its x after a byte that says whether y is odd.
pub fn expand(key: &[u8; 33]) -> Option<[u8; 64]> {
    if key[0] != 2 && key[0] != 3 {
        return None;
    }
    let field = Field::new(4, P);
    let curve = curve(&field);
    let x = field.read(&key[1..])?;
    let mut y = field.sqrt(&curve.right_side(&x))?;
    if field.is_odd(&y) != (key[0] == 3) {
        y = field.neg(&y);
    }
    let mut out = [0u8; 64];
    field.write(&x, &mut out[..32]);
    field.write(&y, &mut out[32..]);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: [u8; 32] = [0x11; 32];

    #[test]
    fn signatures_name_their_key() {
        let key = public_key(&SECRET, &[7; 32]).unwrap();
        assert_eq!(public_key(&SECRET, &[0xee; 32]), Some(key));
        for i in 1..20 {
            let hash = [i; 32];
            let made = sign(&hash, &SECRET, &[i ^ 0x55; 32], &[i; 32]).unwrap();
            assert!(is_low_s(&made.s));
            assert_eq!(recover(&hash, &made.r, &made.s, made.odd), Some(key));
        }
        let mut short = [0u8; 33];
        short[0] = 2 + (key[63] & 1);
        short[1..].copy_from_slice(&key[..32]);
        assert_eq!(expand(&short), Some(key));
    }

    #[test]
    fn both_sides_share_a_secret() {
        let other = [0x22; 32];
        let a = shared_secret(&SECRET, &public_key(&other, &[1; 32]).unwrap(), &[2; 32]);
        let b = shared_secret(&other, &public_key(&SECRET, &[3; 32]).unwrap(), &[4; 32]);
        assert!(a.is_some() && a == b);
        // Not on the curve.
        assert_eq!(shared_secret(&SECRET, &[1; 64], &[2; 32]), None);
        assert_eq!(public_key(&[0; 32], &[1; 32]), None);
        assert_eq!(public_key(&[0xff; 32], &[1; 32]), None);
    }

    /// The keys 1 and 2 have the generator and its double.
    #[test]
    fn known_keys() {
        let mut secret = [0u8; 32];
        secret[31] = 1;
        let key = public_key(&secret, &[9; 32]).unwrap();
        assert_eq!(key[..4], [0x79, 0xbe, 0x66, 0x7e]);
        assert_eq!(key[60..], [0xfb, 0x10, 0xd4, 0xb8]);
        secret[31] = 2;
        let key = public_key(&secret, &[9; 32]).unwrap();
        assert_eq!(key[..4], [0xc6, 0x04, 0x7f, 0x94]);
    }
}
