// ECDSA signatures on secp256k1, with the recovery of the key from them, and
// secrets that two keys share.

use crate::base::{Base, Element};
use crate::field::{Arithmetic, FE_ZERO, Fe, Field, from_be_bytes};
use crate::point::{Curve, Jacobian};

const N: Fe = [
    0xbfd25e8cd0364141,
    0xbaaedce6af48a03b,
    0xfffffffffffffffe,
    0xffffffffffffffff,
    0,
    0,
];
/// The generator.
const G: (Element, Element) = (
    [
        0x59f2815b16f81798,
        0x029bfcdb2dce28d9,
        0x55a06295ce870b07,
        0x79be667ef9dcbbac,
    ],
    [
        0x9c47d08ffb10d4b8,
        0xfd17b448a6855419,
        0x5da4fbfc0e1108a8,
        0x483ada7726a3c465,
    ],
);

// LAMBDA times a point is the point with BETA times its x. So a number can be split
// in two with half as many bits, where the second one is for that other point. The
// other constants find the two: they come from a short basis of all pairs (a, b)
// for which a + LAMBDA b is a multiple of the order.
const LAMBDA: Fe = [
    0xdf02967c1b23bd72,
    0x122e22ea20816678,
    0xa5261c028812645a,
    0x5363ad4cc05c30e0,
    0,
    0,
];
const BETA: Element = [
    0xc1396c28719501ee,
    0x9cf0497512f58995,
    0x6e64479eac3434e9,
    0x7ae96a2b657c0710,
];
const SHARES: [[u64; 4]; 2] = [
    [
        0xe893209a45dbb031,
        0x3daa8a1471e8ca7f,
        0xe86c90e49284eb15,
        0x3086d221a7d46bcd,
    ],
    [
        0x1571b4ae8ac47f71,
        0x221208ac9df506c6,
        0x6f547fa90abfe4c4,
        0xe4437ed6010e8828,
    ],
];
const SECONDS: [Fe; 2] = [
    [0x6f547fa90abfe4c3, 0xe4437ed6010e8828, 0, 0, 0, 0],
    [
        0xd765cda83db1562c,
        0x8a280ac50774346d,
        0xfffffffffffffffe,
        0xffffffffffffffff,
        0,
        0,
    ],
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

const CURVE: Curve<'static, Base> = Curve {
    field: &Base,
    a: [0; 4],
    b: [7, 0, 0, 0],
};

/// The public key, as x and y, whose signature of `hash` is `r` and `s`.
///
/// `odd` is the parity of the y coordinate of the signature's point. Its x
/// coordinate is taken to be `r`, as Ethereum has no way to say otherwise.
pub fn recover(hash: &[u8; 32], r: &[u8; 32], s: &[u8; 32], odd: bool) -> Option<[u8; 64]> {
    let scalars = Field::new(4, N);
    let r_scalar = scalars.read(r)?;
    let s_scalar = scalars.read(s)?;
    if r_scalar == FE_ZERO || s_scalar == FE_ZERO {
        return None;
    }
    let x = Base.read(r)?;
    let mut y = Base.sqrt(&CURVE.right_side(&x))?;
    if Base.is_odd(&y) != odd {
        y = Base.neg(&y);
    }

    // The key is (s R - h G) / r.
    let inverse = scalars.invert(&r_scalar);
    let hash_scalar = scalars.reduced(&from_be_bytes(hash));
    let u1 = scalars.neg(&scalars.mul(&hash_scalar, &inverse));
    let u2 = scalars.mul(&s_scalar, &inverse);
    write_point(&add_multiples(&scalars, &G, &u1, &(x, y), &u2))
}

fn write_point(point: &Jacobian<Element>) -> Option<[u8; 64]> {
    let (x, y) = CURVE.affine(point)?;
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&Base.write(&x));
    out[32..].copy_from_slice(&Base.write(&y));
    Some(out)
}

/// The upper half of `a * b`, divided by 2^128 and rounded.
fn share(a: &Fe, b: &[u64; 4]) -> Fe {
    let mut wide = [0u64; 8];
    let mut i = 0;
    while i < 4 {
        let mut carry = 0u64;
        let mut j = 0;
        while j < 4 {
            let term = a[j] as u128 * b[i] as u128 + wide[i + j] as u128 + carry as u128;
            wide[i + j] = term as u64;
            carry = (term >> 64) as u64;
            j += 1;
        }
        wide[i + 4] = carry;
        i += 1;
    }
    let rounded = (wide[7] as u128) << 64 | wide[6] as u128;
    let rounded = rounded.wrapping_add((wide[5] >> 63) as u128);
    [rounded as u64, (rounded >> 64) as u64, 0, 0, 0, 0]
}

/// Splits a number into `a + LAMBDA b` with short ones.
fn split(scalars: &Field, scalar: &Fe) -> [Fe; 2] {
    let value = scalars.value(scalar);
    let mut second = FE_ZERO;
    for (part, factor) in SHARES.iter().zip(&SECONDS) {
        let part = scalars.reduced(&share(&value, part));
        second = scalars.add(&second, &scalars.mul(&part, &scalars.reduced(factor)));
    }
    let first = scalars.sub(scalar, &scalars.mul(&second, &scalars.reduced(&LAMBDA)));
    [first, second]
}

/// The odd digits from -15 to 15, with zeros between them, that make up a number.
/// The first is the least significant, and one for 2^i is at i.
struct Digits {
    digits: [i8; 260],
    count: usize,
}

fn digits(scalars: &Field, scalar: &Fe) -> Digits {
    // The negative of a large number is short.
    let is_negative = scalars.is_large(scalar);
    let mut value = if is_negative {
        scalars.value(&scalars.neg(scalar))
    } else {
        scalars.value(scalar)
    };
    let mut out = Digits {
        digits: [0; 260],
        count: 0,
    };
    let mut at = 0;
    // The fifth limb is empty, so that nothing is lost when a digit is taken away.
    while at < 260 && value != FE_ZERO {
        if value[0] & 1 == 1 {
            let low = (value[0] & 31) as i8;
            let digit = if low > 16 { low - 32 } else { low };
            value[0] &= !31;
            if digit < 0 {
                let mut carry = 32;
                let mut i = 0;
                while i < 5 {
                    let (sum, is_over) = value[i].overflowing_add(carry);
                    value[i] = sum;
                    carry = is_over as u64;
                    i += 1;
                }
            }
            out.digits[at] = if is_negative { -digit } else { digit };
            out.count = at + 1;
        }
        let mut i = 0;
        while i < 5 {
            value[i] = value[i] >> 1 | value[i + 1] << 63;
            i += 1;
        }
        at += 1;
    }
    out
}

/// `p * a + q * b`.
fn add_multiples(
    scalars: &Field,
    p: &(Element, Element),
    a: &Fe,
    q: &(Element, Element),
    b: &Fe,
) -> Jacobian<Element> {
    let mut numbers = Vec::with_capacity(4);
    let mut tables = Vec::with_capacity(4);
    let mut count = 0;
    for (point, scalar) in [(p, a), (q, b)] {
        // Its odd multiples up to 15, and the same for LAMBDA times the point.
        let mut multiples = [CURVE.jacobian(&Some(*point)); 8];
        let twice = CURVE.double(&multiples[0]);
        let mut i = 1;
        while i < 8 {
            multiples[i] = CURVE.add(&multiples[i - 1], &twice);
            i += 1;
        }
        let mut others = multiples;
        for other in others.iter_mut() {
            other.x = Base.mul(&other.x, &BETA);
        }
        for (part, table) in split(scalars, scalar).iter().zip([multiples, others]) {
            let number = digits(scalars, part);
            count = std::cmp::max(count, number.count);
            numbers.push(number);
            tables.push(table);
        }
    }
    let mut result = CURVE.infinity();
    let mut at = count;
    while at > 0 {
        at -= 1;
        result = CURVE.double(&result);
        for (number, table) in numbers.iter().zip(&tables) {
            let digit = number.digits[at];
            if digit == 0 {
                continue;
            }
            let mut point = table[(digit.unsigned_abs() / 2) as usize];
            if digit < 0 {
                point.y = Base.neg(&point.y);
            }
            result = CURVE.add(&result, &point);
        }
    }
    result
}

/// A secret number times a point. The secret is split in two random parts, so
/// that the time says nothing about it.
fn multiply(
    scalars: &Field,
    point: &(Element, Element),
    secret: &Fe,
    random: &[u8; 32],
) -> Jacobian<Element> {
    let one = scalars.reduced(&from_be_bytes(random));
    let other = scalars.sub(secret, &one);
    add_multiples(scalars, point, &one, point, &other)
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
    let secret = read_secret(&scalars, secret)?;
    write_point(&multiply(&scalars, &G, &secret, random))
}

/// What both can compute who have one of the two secret keys: their product with
/// the generator, as x and y.
pub fn shared_point(secret: &[u8; 32], public: &[u8; 64], random: &[u8; 32]) -> Option<[u8; 64]> {
    let scalars = Field::new(4, N);
    let secret = read_secret(&scalars, secret)?;
    let mut half = [0u8; 32];
    half.copy_from_slice(&public[..32]);
    let x = Base.read(&half)?;
    half.copy_from_slice(&public[32..]);
    let y = Base.read(&half)?;
    if !CURVE.contains(&x, &y) {
        return None;
    }
    write_point(&multiply(&scalars, &(x, y), &secret, random))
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
    let secret = read_secret(&scalars, secret)?;
    let nonce = read_secret(&scalars, nonce)?;
    let point = write_point(&multiply(&scalars, &G, &nonce, random))?;
    let mut r = [0u8; 32];
    r.copy_from_slice(&point[..32]);
    let r_scalar = read_secret(&scalars, &r)?;

    let hash_scalar = scalars.reduced(&from_be_bytes(hash));
    let sum = scalars.add(&hash_scalar, &scalars.mul(&r_scalar, &secret));
    let mut s_scalar = scalars.mul(&sum, &scalars.invert(&nonce));
    if s_scalar == FE_ZERO {
        return None;
    }
    let mut odd = point[63] & 1 == 1;
    if scalars.is_large(&s_scalar) {
        s_scalar = scalars.neg(&s_scalar);
        odd = !odd;
    }
    let mut s = [0u8; 32];
    scalars.write(&s_scalar, &mut s);
    Some(Signature { r, s, odd })
}

/// The opposite of `expand`.
pub fn shorten(key: &[u8; 64]) -> [u8; 33] {
    let mut out = [0u8; 33];
    out[0] = 2 + (key[63] & 1);
    out[1..].copy_from_slice(&key[..32]);
    out
}

/// A public key as x and y, from its x after a byte that says whether y is odd.
pub fn expand(key: &[u8; 33]) -> Option<[u8; 64]> {
    if key[0] != 2 && key[0] != 3 {
        return None;
    }
    let mut half = [0u8; 32];
    half.copy_from_slice(&key[1..]);
    let x = Base.read(&half)?;
    let mut y = Base.sqrt(&CURVE.right_side(&x))?;
    if Base.is_odd(&y) != (key[0] == 3) {
        y = Base.neg(&y);
    }
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&half);
    out[32..].copy_from_slice(&Base.write(&y));
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: [u8; 32] = [0x11; 32];

    /// The split and the digits give what doubling and adding bit by bit gives.
    #[test]
    fn multiples_are_right() {
        let scalars = Field::new(4, N);
        let g = CURVE.jacobian(&Some(G));
        let mut seed = 5u64;
        let mut random = || {
            let mut number = FE_ZERO;
            for limb in number.iter_mut().take(4) {
                seed = seed.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(11);
                *limb = seed ^ seed >> 31;
            }
            number
        };
        let mut numbers = vec![FE_ZERO, [1, 0, 0, 0, 0, 0], [16, 0, 0, 0, 0, 0], LAMBDA];
        for change in [1, 2, 16, 17] {
            let mut number = N;
            number[0] -= change;
            numbers.push(number);
        }
        for _ in 0..40 {
            numbers.push(random());
        }
        for (i, a) in numbers.iter().enumerate() {
            let a = scalars.reduced(a);
            let b = scalars.reduced(&numbers[(i * 7 + 3) % numbers.len()]);
            for part in split(&scalars, &a) {
                assert!(digits(&scalars, &part).count < 131);
            }
            let q = CURVE.mul(&g, &random()[..4]);
            let point = CURVE.affine(&q).unwrap();
            let (u, v) = (scalars.value(&a), scalars.value(&b));
            let slow = CURVE.mul_two(&g, &u, &q, &v);
            let fast = add_multiples(&scalars, &G, &a, &point, &b);
            assert_eq!(write_point(&fast), write_point(&slow));
        }
    }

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
        let a = shared_point(&SECRET, &public_key(&other, &[1; 32]).unwrap(), &[2; 32]);
        let b = shared_point(&other, &public_key(&SECRET, &[3; 32]).unwrap(), &[4; 32]);
        assert!(a.is_some() && a == b);
        // Not on the curve.
        assert_eq!(shared_point(&SECRET, &[1; 64], &[2; 32]), None);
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
