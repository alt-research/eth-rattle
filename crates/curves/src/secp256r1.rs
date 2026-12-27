// Verification of ECDSA signatures on secp256r1, which is also called P-256.

use std::sync::OnceLock;

use crate::field::{Arithmetic, FullField, SHORT_ZERO, Short, from_be_bytes};
use crate::point::{Curve, Jacobian, digits_modulo};

/// The field of the coordinates.
pub(crate) const FIELD: FullField = FullField {
    modulus: [
        0xffffffffffffffff,
        0x00000000ffffffff,
        0x0000000000000000,
        0xffffffff00000001,
    ],
    factor: 0x0000000000000001,
    one: [
        0x0000000000000001,
        0xffffffff00000000,
        0xffffffffffffffff,
        0x00000000fffffffe,
    ],
    radix_squared: [
        0x0000000000000003,
        0xfffffffbffffffff,
        0xfffffffffffffffe,
        0x00000004fffffffd,
    ],
    top_inverse: 256,
};
/// The numbers modulo the group's order.
pub(crate) const SCALARS: FullField = FullField {
    modulus: [
        0xf3b9cac2fc632551,
        0xbce6faada7179e84,
        0xffffffffffffffff,
        0xffffffff00000000,
    ],
    factor: 0xccd1c8aaee00bc4f,
    one: [
        0x0c46353d039cdaaf,
        0x4319055258e8617b,
        0x0000000000000000,
        0x00000000ffffffff,
    ],
    radix_squared: [
        0x83244c95be79eea2,
        0x4699799c49bd6fa6,
        0x2845b2392b6bec59,
        0x66e12d94f3d95620,
    ],
    top_inverse: 256,
};
const B: Short = [
    0x3bce3c3e27d2604b,
    0x651d06b0cc53b0f6,
    0xb3ebbd55769886bc,
    0x5ac635d8aa3a93e7,
];
const G_X: Short = [
    0xf4a13945d898c296,
    0x77037d812deb33a0,
    0xf8bce6e563a440f2,
    0x6b17d1f2e12c4247,
];
const G_Y: Short = [
    0xcbb6406837bf51f5,
    0x2bce33576b315ece,
    0x8ee7eb4a7c0f9e16,
    0x4fe342e2fe1a7f9b,
];

/// Whether `r` and `s` are a signature of `hash` by the key at `x` and `y`.
/// Each argument has 32 bytes.
pub fn verify(hash: &[u8], r: &[u8], s: &[u8], x: &[u8], y: &[u8]) -> bool {
    check(hash, r, s, x, y).unwrap_or(false)
}

/// How many bits the digits have for multiples of the generator, and of the key.
const G_WIDTH: usize = 10;
const WIDTH: usize = 5;

/// The first odd multiples of the generator.
static G_MULTIPLES: OnceLock<Vec<(Short, Short)>> = OnceLock::new();

fn curve(field: &FullField) -> Curve<'_, FullField> {
    Curve {
        field,
        a: field.neg(&field.small(3)),
        b: field.reduced(&B),
    }
}

fn generator() -> (Short, Short) {
    (FIELD.reduced(&G_X), FIELD.reduced(&G_Y))
}

/// The generator times `of_g`, and the key times `of_key`.
fn add_multiples(of_g: &Short, key: &(Short, Short), of_key: &Short) -> Jacobian<Short> {
    let field = FIELD;
    let curve = curve(&field);
    let find = || curve.odd_multiples(&generator(), 1 << (G_WIDTH - 2));
    let g_multiples = G_MULTIPLES.get_or_init(find);
    let key_multiples = curve.odd_multiples(key, 1 << (WIDTH - 2));
    curve.add_two([
        (&digits_modulo(&SCALARS, of_g, G_WIDTH), g_multiples),
        (&digits_modulo(&SCALARS, of_key, WIDTH), &key_multiples),
    ])
}

fn check(hash: &[u8], r: &[u8], s: &[u8], x: &[u8], y: &[u8]) -> Option<bool> {
    let scalars = &SCALARS;
    let field = FIELD;
    let r_scalar = scalars.read(r)?;
    let s_scalar = scalars.read(s)?;
    if r_scalar == SHORT_ZERO || s_scalar == SHORT_ZERO {
        return None;
    }
    let curve = curve(&field);
    // The point at infinity is written as two zeros, which aren't on the
    // curve.
    let key = (field.read(x)?, field.read(y)?);
    if !curve.contains(&key.0, &key.1) {
        return None;
    }

    let inverse = scalars.invert(&s_scalar);
    let hash_scalar = scalars.reduced(&from_be_bytes(hash));
    let of_g = scalars.mul(&hash_scalar, &inverse);
    let of_key = scalars.mul(&r_scalar, &inverse);
    let (found, _) = curve.affine(&add_multiples(&of_g, &key, &of_key))?;
    Some(scalars.reduced(&field.value(&found)) == r_scalar)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::field::raw_half;

    /// The tables and digits give what doubling and adding bit by bit gives.
    #[test]
    fn multiples_are_right() {
        let field = FIELD;
        let curve = curve(&field);
        let g = curve.jacobian(&Some(generator()));
        let mut seed = 7u64;
        let mut random = || {
            let mut number = SHORT_ZERO;
            for limb in number.iter_mut().take(4) {
                seed = seed.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(11);
                *limb = seed ^ seed >> 31;
            }
            number
        };
        let mut numbers = vec![SHORT_ZERO, [1, 0, 0, 0], [16, 0, 0, 0], [31, 0, 0, 0]];
        for change in [1, 2, 16, 17] {
            let mut number = SCALARS.modulus;
            number[0] -= change;
            numbers.push(number);
        }
        // Around half of the order, where the digits begin to be of the negative.
        for change in [0, 1, 2] {
            let mut number = raw_half(&SCALARS.modulus, false);
            number[0] += change;
            numbers.push(number);
        }
        for _ in 0..40 {
            numbers.push(random());
        }
        for (i, a) in numbers.iter().enumerate() {
            let a = SCALARS.reduced(a);
            let b = SCALARS.reduced(&numbers[(i * 7 + 3) % numbers.len()]);
            let q = match i % 4 {
                // The sum has to double the generator, or to end at infinity.
                0 => g,
                1 => curve.mul(&g, &SCALARS.value(&SCALARS.neg(&SCALARS.one()))),
                _ => curve.mul(&g, &random()[..4]),
            };
            let key = curve.affine(&q).unwrap();
            assert!(curve.contains(&key.0, &key.1));
            let slow = curve.mul_two(&g, &SCALARS.value(&a), &q, &SCALARS.value(&b));
            let fast = add_multiples(&a, &key, &b);
            assert_eq!(curve.affine(&fast), curve.affine(&slow), "{i}");
            // The sum of a point and its opposite.
            if i % 4 == 1 {
                assert!(curve.is_infinity(&add_multiples(&a, &key, &a)));
            }
        }
    }
}
