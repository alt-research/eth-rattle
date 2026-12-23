// ECDSA signatures on secp256k1, with the recovery of the key from them, and
// secrets that two keys share.

use std::sync::OnceLock;

use crate::base::{Base, Element};
use crate::field::{Arithmetic, Field, SHORT_ZERO, Short, from_be_bytes};
use crate::point::{Curve, Jacobian, digit_of};

/// The numbers modulo the group's order.
pub(crate) const SCALARS: Field<4> = Field {
    modulus: [
        0xbfd25e8cd0364141,
        0xbaaedce6af48a03b,
        0xfffffffffffffffe,
        0xffffffffffffffff,
    ],
    factor: 0x4b0dff665588b13f,
    one: [
        0x402da1732fc9bebf,
        0x4551231950b75fc4,
        0x0000000000000001,
        0x0000000000000000,
    ],
    radix_squared: [
        0x896cf21467d7d140,
        0x741496c20e7cf878,
        0xe697f5e45bcd07c6,
        0x9d671cd581c69bc5,
    ],
};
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
const LAMBDA: Short = [
    0xdf02967c1b23bd72,
    0x122e22ea20816678,
    0xa5261c028812645a,
    0x5363ad4cc05c30e0,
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
const SECONDS: [Short; 2] = [
    [0x6f547fa90abfe4c3, 0xe4437ed6010e8828, 0, 0],
    [
        0xd765cda83db1562c,
        0x8a280ac50774346d,
        0xfffffffffffffffe,
        0xffffffffffffffff,
    ],
];

/// Whether `s` is at most half of the group's order, as a transaction's must
/// be.
pub fn is_low_s(s: &[u8; 32]) -> bool {
    let scalars = &SCALARS;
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
    let scalars = &SCALARS;
    let r_scalar = scalars.read(r)?;
    let s_scalar = scalars.read(s)?;
    if r_scalar == SHORT_ZERO || s_scalar == SHORT_ZERO {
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
    write_point(&add_multiples(scalars, &[u1], &(x, y), &[u2]))
}

fn write_point(point: &Jacobian<Element>) -> Option<[u8; 64]> {
    let (x, y) = CURVE.affine(point)?;
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&Base.write(&x));
    out[32..].copy_from_slice(&Base.write(&y));
    Some(out)
}

/// The upper half of `a * b`, divided by 2^128 and rounded.
fn share(a: &Short, b: &[u64; 4]) -> Short {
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
    [rounded as u64, (rounded >> 64) as u64, 0, 0]
}

/// Splits a number into `a + LAMBDA b` with short ones.
fn split(scalars: &Field<4>, scalar: &Short) -> [Short; 2] {
    let value = scalars.value(scalar);
    let mut second = SHORT_ZERO;
    for (part, factor) in SHARES.iter().zip(&SECONDS) {
        let part = scalars.reduced(&share(&value, part));
        second = scalars.add(&second, &scalars.mul(&part, &scalars.reduced(factor)));
    }
    let first = scalars.sub(scalar, &scalars.mul(&second, &scalars.reduced(&LAMBDA)));
    [first, second]
}

/// The digits of a number with zeros between them. All others are odd, and in absolute value
/// below 2^(width - 1). The first is the least significant, and one for 2^i is at i.
struct Digits {
    digits: [i16; 256],
    count: usize,
}

fn digits(value: &Short, is_negative: bool, width: usize) -> Digits {
    let mut out = Digits {
        digits: [0; 256],
        count: 0,
    };
    let mut bits = 256;
    while bits > 0 && value[bits / 64 - 1] == 0 {
        bits -= 64;
    }
    // After a digit below zero, the rest of the number is one more.
    let mut more = 0;
    let mut at = 0;
    // The number is at most half of the order, so nothing is left after 256 bits.
    while at < 256 && (at < bits || more == 1) {
        if (value[at / 64] >> (at % 64)) & 1 == more {
            at += 1;
            continue;
        }
        let mut digit = digit_of(value, at, width) as i16 + more as i16;
        more = 0;
        if digit > 1 << (width - 1) {
            digit -= 1 << width;
            more = 1;
        }
        out.digits[at] = if is_negative { -digit } else { digit };
        out.count = at + 1;
        at += width;
    }
    out
}

/// The first odd multiples of a point, as x and y for a z that they share.
fn odd_multiples(point: &(Element, Element), count: usize) -> (Vec<(Element, Element)>, Element) {
    let twice = CURVE.double(&CURVE.jacobian(&Some(*point)));
    let step = (twice.x, twice.y);
    // If the z of all points lacks that of the double, the double is easier to add.
    let square = Base.square(&twice.z);
    let mut multiple = Jacobian {
        x: Base.mul(&point.0, &square),
        y: Base.mul(&point.1, &Base.mul(&square, &twice.z)),
        z: Base.one(),
    };
    let mut multiples = Vec::with_capacity(count);
    let mut before = Vec::with_capacity(count);
    let mut product = Base.one();
    while multiples.len() < count {
        if !multiples.is_empty() {
            multiple = CURVE.add_affine(&multiple, &step);
        }
        multiples.push(multiple);
        before.push(product);
        product = Base.mul(&product, &multiple.z);
    }
    // They share the product of all z. Each one lacks what comes before it and after it.
    let mut out = vec![(product, product); count];
    let mut after = Base.one();
    let mut at = count;
    while at > 0 {
        at -= 1;
        let multiple = &multiples[at];
        let factor = Base.mul(&before[at], &after);
        let square = Base.square(&factor);
        let x = Base.mul(&multiple.x, &square);
        out[at] = (x, Base.mul(&multiple.y, &Base.mul(&square, &factor)));
        after = Base.mul(&after, &multiple.z);
    }
    (out, Base.mul(&product, &twice.z))
}

/// How many bits the digits have for multiples of the generator, and of other points.
const G_WIDTH: usize = 10;
const WIDTH: usize = 5;

/// The first odd multiples of the generator, and of 2^128 times the generator.
static G_MULTIPLES: OnceLock<[Vec<(Element, Element)>; 2]> = OnceLock::new();

fn find_g_multiples() -> [Vec<(Element, Element)>; 2] {
    let mut high = CURVE.jacobian(&Some(G));
    let mut i = 0;
    while i < 128 {
        high = CURVE.double(&high);
        i += 1;
    }
    let high = CURVE.affine(&high).unwrap_or(G);
    [G, high].map(|point| {
        let (mut multiples, z) = odd_multiples(&point, 1 << (G_WIDTH - 2));
        let inverse = Base.invert(&z);
        let square = Base.square(&inverse);
        let cube = Base.mul(&square, &inverse);
        for (x, y) in multiples.iter_mut() {
            *x = Base.mul(x, &square);
            *y = Base.mul(y, &cube);
        }
        multiples
    })
}

/// The generator times the sum of `of_g`, and `point` times the sum of `of_point`.
fn add_multiples(
    scalars: &Field<4>,
    of_g: &[Short],
    point: &(Element, Element),
    of_point: &[Short],
) -> Jacobian<Element> {
    let g_multiples = G_MULTIPLES.get_or_init(find_g_multiples);
    let (mut multiples, mut others, mut z) = (Vec::new(), Vec::new(), Base.one());
    if !of_point.is_empty() {
        (multiples, z) = odd_multiples(point, 1 << (WIDTH - 2));
        // The same for LAMBDA times the point.
        others = multiples.clone();
        for other in others.iter_mut() {
            other.0 = Base.mul(&other.0, &BETA);
        }
    }

    // Digits, the multiples that they are for, and whether those have the shared z.
    let mut numbers = Vec::with_capacity(4);
    for scalar in of_point {
        for (part, table) in split(scalars, scalar).iter().zip([&multiples, &others]) {
            // The negative of a large number is short.
            let is_negative = scalars.is_large(part);
            let part = if is_negative {
                scalars.neg(part)
            } else {
                *part
            };
            let number = digits(&scalars.value(&part), is_negative, WIDTH);
            numbers.push((number, table, true));
        }
    }
    for scalar in of_g {
        let value = scalars.value(scalar);
        for (i, table) in g_multiples.iter().enumerate() {
            let half = [value[2 * i], value[2 * i + 1], 0, 0];
            numbers.push((digits(&half, false, G_WIDTH), table, false));
        }
    }
    let mut at = 0;
    for (number, _, _) in &numbers {
        at = std::cmp::max(at, number.count);
    }
    let mut result = CURVE.infinity();
    while at > 0 {
        at -= 1;
        result = CURVE.double(&result);
        for (number, table, has_shared_z) in &numbers {
            let digit = number.digits[at];
            if digit == 0 {
                continue;
            }
            let (x, mut y) = table[(digit.unsigned_abs() / 2) as usize];
            if digit < 0 {
                y = Base.neg(&y);
            }
            result = if *has_shared_z {
                CURVE.add_affine(&result, &(x, y))
            } else {
                CURVE.add_affine_without(&result, &(x, y), &z)
            };
        }
    }
    // The shared z was left out until now.
    result.z = Base.mul(&result.z, &z);
    result
}

/// Splits a secret number in two random parts, so that the time to multiply by them says
/// nothing about it.
fn hide(scalars: &Field<4>, secret: &Short, random: &[u8; 32]) -> [Short; 2] {
    let one = scalars.reduced(&from_be_bytes(random));
    [one, scalars.sub(secret, &one)]
}

/// A secret number times the generator.
fn multiply_g(scalars: &Field<4>, secret: &Short, random: &[u8; 32]) -> Jacobian<Element> {
    add_multiples(scalars, &hide(scalars, secret, random), &G, &[])
}

/// Reads a secret key, which is a number from 1 to the group's order.
fn read_secret(scalars: &Field<4>, secret: &[u8; 32]) -> Option<Short> {
    let secret = scalars.read(secret)?;
    if secret == SHORT_ZERO {
        None
    } else {
        Some(secret)
    }
}

/// The public key, as x and y, of a secret one.
pub fn public_key(secret: &[u8; 32], random: &[u8; 32]) -> Option<[u8; 64]> {
    let scalars = &SCALARS;
    let secret = read_secret(scalars, secret)?;
    write_point(&multiply_g(scalars, &secret, random))
}

/// What both can compute who have one of the two secret keys: their product with
/// the generator, as x and y.
pub fn shared_point(secret: &[u8; 32], public: &[u8; 64], random: &[u8; 32]) -> Option<[u8; 64]> {
    let scalars = &SCALARS;
    let secret = read_secret(scalars, secret)?;
    let mut half = [0u8; 32];
    half.copy_from_slice(&public[..32]);
    let x = Base.read(&half)?;
    half.copy_from_slice(&public[32..]);
    let y = Base.read(&half)?;
    if !CURVE.contains(&x, &y) {
        return None;
    }
    let parts = hide(scalars, &secret, random);
    write_point(&add_multiples(scalars, &[], &(x, y), &parts))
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
    let scalars = &SCALARS;
    let secret = read_secret(scalars, secret)?;
    let nonce = read_secret(scalars, nonce)?;
    let point = write_point(&multiply_g(scalars, &nonce, random))?;
    let mut r = [0u8; 32];
    r.copy_from_slice(&point[..32]);
    let r_scalar = read_secret(scalars, &r)?;

    let hash_scalar = scalars.reduced(&from_be_bytes(hash));
    let sum = scalars.add(&hash_scalar, &scalars.mul(&r_scalar, &secret));
    // How long an inverse takes depends on the number, and whoever knows the nonce has
    // the key. So this inverts a random multiple of it.
    let blind = scalars.reduced(&from_be_bytes(random));
    let inverse = scalars.mul(&blind, &scalars.invert(&scalars.mul(&nonce, &blind)));
    let mut s_scalar = scalars.mul(&sum, &inverse);
    if s_scalar == SHORT_ZERO {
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
        let scalars = &SCALARS;
        let g = CURVE.jacobian(&Some(G));
        let mut seed = 5u64;
        let mut random = || {
            let mut number = SHORT_ZERO;
            for limb in number.iter_mut().take(4) {
                seed = seed.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(11);
                *limb = seed ^ seed >> 31;
            }
            number
        };
        let mut numbers = vec![SHORT_ZERO, [1, 0, 0, 0], [16, 0, 0, 0], LAMBDA];
        for change in [1, 2, 16, 17] {
            let mut number = SCALARS.modulus;
            number[0] -= change;
            numbers.push(number);
        }
        for _ in 0..40 {
            numbers.push(random());
        }
        for (i, a) in numbers.iter().enumerate() {
            let a = scalars.reduced(a);
            let b = scalars.reduced(&numbers[(i * 7 + 3) % numbers.len()]);
            for part in split(scalars, &a) {
                let value = scalars.value(&part);
                let other = scalars.value(&scalars.neg(&part));
                let is_short = |value: &Short| value[2] < 8 && value[3] == 0;
                assert!(is_short(&value) || is_short(&other));
            }
            let q = CURVE.mul(&g, &random()[..4]);
            let point = CURVE.affine(&q).unwrap();
            let (u, v) = (scalars.value(&a), scalars.value(&b));
            let slow = CURVE.mul_two(&g, &u, &q, &v);
            let fast = add_multiples(scalars, &[a], &point, &[b]);
            assert_eq!(write_point(&fast), write_point(&slow));
            // Each part alone, and in two parts.
            let slow = write_point(&CURVE.mul(&g, &u));
            assert_eq!(write_point(&multiply_g(scalars, &a, &[i as u8; 32])), slow);
            let slow = write_point(&CURVE.mul(&q, &v));
            let parts = hide(scalars, &b, &[i as u8 ^ 0xa5; 32]);
            assert_eq!(
                write_point(&add_multiples(scalars, &[], &point, &parts)),
                slow
            );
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
