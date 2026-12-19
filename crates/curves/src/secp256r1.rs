// Verification of ECDSA signatures on secp256r1, which is also called P-256.

use crate::field::{Arithmetic, FE_ZERO, Fe, Field, from_be_bytes};
use crate::point::Curve;

const P: Fe = [
    0xffffffffffffffff,
    0x00000000ffffffff,
    0x0000000000000000,
    0xffffffff00000001,
    0,
    0,
];
const N: Fe = [
    0xf3b9cac2fc632551,
    0xbce6faada7179e84,
    0xffffffffffffffff,
    0xffffffff00000000,
    0,
    0,
];
const B: Fe = [
    0x3bce3c3e27d2604b,
    0x651d06b0cc53b0f6,
    0xb3ebbd55769886bc,
    0x5ac635d8aa3a93e7,
    0,
    0,
];
const G_X: Fe = [
    0xf4a13945d898c296,
    0x77037d812deb33a0,
    0xf8bce6e563a440f2,
    0x6b17d1f2e12c4247,
    0,
    0,
];
const G_Y: Fe = [
    0xcbb6406837bf51f5,
    0x2bce33576b315ece,
    0x8ee7eb4a7c0f9e16,
    0x4fe342e2fe1a7f9b,
    0,
    0,
];

/// Whether `r` and `s` are a signature of `hash` by the key at `x` and `y`.
/// Each argument has 32 bytes.
pub fn verify(hash: &[u8], r: &[u8], s: &[u8], x: &[u8], y: &[u8]) -> bool {
    check(hash, r, s, x, y).unwrap_or(false)
}

fn check(hash: &[u8], r: &[u8], s: &[u8], x: &[u8], y: &[u8]) -> Option<bool> {
    let scalars = Field::new(4, N);
    let field = Field::new(4, P);
    let r_scalar = scalars.read(r)?;
    let s_scalar = scalars.read(s)?;
    if r_scalar == FE_ZERO || s_scalar == FE_ZERO {
        return None;
    }
    let curve = Curve {
        field: &field,
        a: field.neg(&field.small(3)),
        b: field.reduced(&B),
    };
    // The point at infinity is written as two zeros, which aren't on the
    // curve.
    let key = (field.read(x)?, field.read(y)?);
    if !curve.contains(&key.0, &key.1) {
        return None;
    }
    let key = curve.jacobian(&Some(key));
    let generator = curve.jacobian(&Some((field.reduced(&G_X), field.reduced(&G_Y))));

    let inverse = scalars.invert(&s_scalar);
    let hash_scalar = scalars.reduced(&from_be_bytes(hash));
    let u1 = scalars.value(&scalars.mul(&hash_scalar, &inverse));
    let u2 = scalars.value(&scalars.mul(&r_scalar, &inverse));
    let (found, _) = curve.affine(&curve.mul_two(&generator, &u1, &key, &u2))?;
    Some(scalars.reduced(&field.value(&found)) == r_scalar)
}
