// Recovery of the public key from an ECDSA signature on secp256k1.

use crate::field::{Arithmetic, FE_ZERO, Fe, Field, from_be_bytes};
use crate::point::Curve;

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
    let curve = Curve {
        field: &field,
        a: FE_ZERO,
        b: field.small(7),
    };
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
