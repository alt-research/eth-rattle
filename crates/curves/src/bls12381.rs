// BLS12-381, in the encoding of EIP-2537.

use crate::InvalidInput;
use crate::constants::BLS12381_GAMMA;
use crate::field::{Arithmetic, Extension, FE_ZERO, Fe, Fe2, Field, Short, from_be_bytes};
use crate::mapping;
use crate::pairing::{Fe12, Tower, Twist};
use crate::point::{Affine, Curve, Jacobian};

/// The field of the coordinates.
pub(crate) const FIELD: Field<6> = Field {
    modulus: [
        0xb9feffffffffaaab,
        0x1eabfffeb153ffff,
        0x6730d2a0f6b0f624,
        0x64774b84f38512bf,
        0x4b1ba7b6434bacd7,
        0x1a0111ea397fe69a,
    ],
    factor: 0x89f3fffcfffcfffd,
    one: [
        0x760900000002fffd,
        0xebf4000bc40c0002,
        0x5f48985753c758ba,
        0x77ce585370525745,
        0x5c071a97a256ec6d,
        0x15f65ec3fa80e493,
    ],
    radix_squared: [
        0xf4df1f341c341746,
        0x0a76e6a609d104f1,
        0x8de5476c4c95b6d5,
        0x67eb88a9939d83c0,
        0x9a793e85b519952d,
        0x11988fe592cae3aa,
    ],
    top_inverse: 2427,
};
/// The numbers modulo the groups' order.
pub(crate) const SCALARS: Field<4> = Field {
    modulus: [
        0xffffffff00000001,
        0x53bda402fffe5bfe,
        0x3339d80809a1d805,
        0x73eda753299d7d48,
    ],
    factor: 0xfffffffeffffffff,
    one: [
        0x00000001fffffffe,
        0x5884b7fa00034802,
        0x998c4fefecbc4ff5,
        0x1824b159acc5056f,
    ],
    radix_squared: [
        0xc999e990f3f29c6d,
        0x2b6cedcb87925c23,
        0x05d314967254398f,
        0x0748d9d99f59ff11,
    ],
    top_inverse: 564,
};
/// Minus the curve's parameter x.
const X: u64 = 0xd201000000010000;

/// A root w of unity of order three, for which (w x, y) is minus x^2 times the
/// point (x, y) of G1.
const BETA: Fe = [
    0x30f1361b798a64e8,
    0xf3b8ddab7ece5a2a,
    0x16a8ca3ac61577f7,
    0xc26a2ff874fd029b,
    0x3636b76660701c6e,
    0x051ba4ab241b6160,
];
/// The inverses of (1 + u)^((p - 1) / 3) and (1 + u)^((p - 1) / 2). With them, the
/// map (x, y) -> (x^p, y^p) of the curve becomes a map of the twist.
const PSI_X: Fe2 = [
    FE_ZERO,
    [
        0x890dc9e4867545c3,
        0x2af322533285a5d5,
        0x50880866309b7e2c,
        0xa20d1b8c7e881024,
        0x14e4f04fe2db9068,
        0x14e56d3f1564853a,
    ],
];
const PSI_Y: Fe2 = [
    [
        0x3e2f585da55c9ad1,
        0x4294213d86c18183,
        0x382844c88b623732,
        0x92ad2afd19103e18,
        0x1d794e4fac7cf0b9,
        0x0bd592fc7d825ec8,
    ],
    [
        0x7bcfa7a25aa30fda,
        0xdc17dec12a927e7c,
        0x2f088dd86b4ebef1,
        0xd1ca2087da74d4a7,
        0x2da2596696cebc1d,
        0x0e2b7eedbbfd87d2,
    ],
];

/// Divides a number by `X`, and returns the rest.
fn divide_by_x(number: &mut Short) -> u64 {
    let mut rest = 0u128;
    let mut i = 4;
    while i > 0 {
        i -= 1;
        let current = rest << 64 | number[i] as u128;
        number[i] = (current / X as u128) as u64;
        rest = current % X as u128;
    }
    rest as u64
}

const G1_X: Fe = [
    0xfb3af00adb22c6bb,
    0x6c55e83ff97a1aef,
    0xa14e3a3f171bac58,
    0xc3688c4f9774b905,
    0x2695638c4fa9ac0f,
    0x17f1d3a73197d794,
];
const G1_Y: Fe = [
    0x0caa232946c5e7e1,
    0xd03cc744a2888ae4,
    0x00db18cb2c04b3ed,
    0xfcf5e095d5d00af6,
    0xa09e30ed741d8ae4,
    0x08b3f481e3aaa0f1,
];
const G2_X: [Fe; 2] = [
    [
        0xd48056c8c121bdb8,
        0x0bac0326a805bbef,
        0xb4510b647ae3d177,
        0xc6e47ad4fa403b02,
        0x260805272dc51051,
        0x024aa2b2f08f0a91,
    ],
    [
        0xe5ac7d055d042b7e,
        0x334cf11213945d57,
        0xb5da61bbdc7f5049,
        0x596bd0d09920b61a,
        0x7dacd3a088274f65,
        0x13e02b6052719f60,
    ],
];
const G2_Y: [Fe; 2] = [
    [
        0xe193548608b82801,
        0x923ac9cc3baca289,
        0x6d429a695160d12c,
        0xadfd9baa8cbdd3a7,
        0x8cc9cdc6da2e351a,
        0x0ce5d527727d6e11,
    ],
    [
        0xaaa9075ff05f79be,
        0x3f370d275cec1da1,
        0x267492ab572e99ab,
        0xcb3e287e85a763af,
        0x32acd2b02bc28b99,
        0x0606c4a02ea734cc,
    ],
];

/// The lines of a point of G2 for the pairing.
pub(crate) type Lines = Vec<[Fe2; 2]>;

pub struct Bls12381 {
    pub(crate) field: Field<6>,
    ext: Extension<6>,
}

impl Default for Bls12381 {
    fn default() -> Bls12381 {
        Bls12381::new()
    }
}

impl Bls12381 {
    pub fn new() -> Bls12381 {
        let field = FIELD;
        Bls12381 {
            field,
            ext: Extension { base: field },
        }
    }

    pub(crate) fn g1(&self) -> Curve<'_, Field<6>> {
        Curve {
            field: &self.field,
            a: FE_ZERO,
            b: self.field.small(4),
        }
    }

    fn g2(&self) -> Curve<'_, Extension<6>> {
        Curve {
            field: &self.ext,
            a: self.ext.zero(),
            b: self.ext.small(4, 4),
        }
    }

    /// A point of G2 that isn't in Montgomery form.
    pub(crate) fn convert(&self, point: &[Fe2; 2]) -> (Fe2, Fe2) {
        let f = &self.field;
        let [x, y] = point;
        (
            [f.reduced(&x[0]), f.reduced(&x[1])],
            [f.reduced(&y[0]), f.reduced(&y[1])],
        )
    }

    pub(crate) fn generator1(&self) -> (Fe, Fe) {
        (self.field.reduced(&G1_X), self.field.reduced(&G1_Y))
    }

    pub(crate) fn minus_generator2(&self) -> (Fe2, Fe2) {
        let (x, y) = self.convert(&[G2_X, G2_Y]);
        (x, self.ext.neg(&y))
    }

    // Encoding. A coordinate is 16 zero bytes and then 48 of its own.

    fn read_field(&self, input: &[u8]) -> Result<Fe, InvalidInput> {
        let mut i = 0;
        while i < 16 {
            if input[i] != 0 {
                return Err(InvalidInput);
            }
            i += 1;
        }
        self.field.read(&input[16..64]).ok_or(InvalidInput)
    }

    fn read_extension(&self, input: &[u8]) -> Result<Fe2, InvalidInput> {
        Ok([
            self.read_field(&input[..64])?,
            self.read_field(&input[64..128])?,
        ])
    }

    /// Reads a point of the curve from 128 bytes. It may have another order.
    fn read_g1(&self, input: &[u8]) -> Result<Affine<Fe>, InvalidInput> {
        let x = self.read_field(&input[..64])?;
        let y = self.read_field(&input[64..128])?;
        if x == FE_ZERO && y == FE_ZERO {
            return Ok(None);
        }
        if !self.g1().contains(&x, &y) {
            return Err(InvalidInput);
        }
        Ok(Some((x, y)))
    }

    /// Reads a point of the twist from 256 bytes. It may have another order.
    fn read_g2(&self, input: &[u8]) -> Result<Affine<Fe2>, InvalidInput> {
        let x = self.read_extension(&input[..128])?;
        let y = self.read_extension(&input[128..256])?;
        if x == self.ext.zero() && y == self.ext.zero() {
            return Ok(None);
        }
        if !self.g2().contains(&x, &y) {
            return Err(InvalidInput);
        }
        Ok(Some((x, y)))
    }

    /// Reads a compressed point of the curve from 48 bytes. It may have another
    /// order.
    pub(crate) fn read_g1_compressed(&self, input: &[u8]) -> Result<Affine<Fe>, InvalidInput> {
        if input.len() != 48 {
            return Err(InvalidInput);
        }
        let flags = input[0] >> 5;
        let mut bytes = [0u8; 48];
        bytes.copy_from_slice(input);
        bytes[0] &= 0x1f;
        if flags & 4 == 0 {
            return Err(InvalidInput);
        }
        let field = &self.field;
        let x = field.read(&bytes).ok_or(InvalidInput)?;
        if flags & 2 != 0 {
            // Infinity has no sign and no other bits.
            return if flags & 1 == 0 && x == FE_ZERO {
                Ok(None)
            } else {
                Err(InvalidInput)
            };
        }
        let mut y = field.sqrt(&self.g1().right_side(&x)).ok_or(InvalidInput)?;
        if field.is_large(&y) != (flags & 1 == 1) {
            y = field.neg(&y);
        }
        Ok(Some((x, y)))
    }

    /// The same for a point that has to have the right order.
    pub(crate) fn read_compressed(&self, input: &[u8]) -> Result<Affine<Fe>, InvalidInput> {
        let point = self.read_g1_compressed(input)?;
        self.check_order_g1(&self.g1().jacobian(&point))?;
        Ok(point)
    }

    fn write_g1(&self, p: &Jacobian<Fe>) -> Vec<u8> {
        let mut out = vec![0u8; 128];
        if let Some((x, y)) = self.g1().affine(p) {
            self.field.write(&x, &mut out[..64]);
            self.field.write(&y, &mut out[64..]);
        }
        out
    }

    fn write_g2(&self, p: &Jacobian<Fe2>) -> Vec<u8> {
        let mut out = vec![0u8; 256];
        if let Some((x, y)) = self.g2().affine(p) {
            self.field.write(&x[0], &mut out[..64]);
            self.field.write(&x[1], &mut out[64..128]);
            self.field.write(&y[0], &mut out[128..192]);
            self.field.write(&y[1], &mut out[192..]);
        }
        out
    }

    /// Checks the order of a point whose z is one, or that is at infinity.
    ///
    /// For a root w of unity of order 3, (x, y) -> (w x, y) is a map f of the
    /// curve to itself with f^2 + f + 1 = 0. If `-[X^2]p` is f(p) for one of the
    /// two w, then `[X^4 - X^2 + 1]p` is zero, and that number is the order. It
    /// is so for all points of that order. The points with this y are p, f(p)
    /// and f(f(p)), so there is no need to know w.
    fn check_order_g1(&self, p: &Jacobian<Fe>) -> Result<(), InvalidInput> {
        let curve = self.g1();
        if curve.is_infinity(p) {
            return Ok(());
        }
        let q = curve.mul(&curve.mul(p, &[X]), &[X]);
        let f = &self.field;
        let zz = f.square(&q.z);
        let same_x = q.x == f.mul(&p.x, &zz);
        let opposite_y = q.y == f.neg(&f.mul(&p.y, &f.mul(&q.z, &zz)));
        if !curve.is_infinity(&q) && opposite_y && !same_x {
            Ok(())
        } else {
            Err(InvalidInput)
        }
    }

    /// The map of the twist that is (x, y) -> (x^p, y^p) on the curve. On G2 it
    /// multiplies by p, which is the parameter x modulo the order.
    fn psi(&self, p: &Jacobian<Fe2>) -> Jacobian<Fe2> {
        let e = &self.ext;
        Jacobian {
            x: e.mul(&e.conjugate(&p.x), &PSI_X),
            y: e.mul(&e.conjugate(&p.y), &PSI_Y),
            z: e.conjugate(&p.z),
        }
    }

    fn negative(&self, p: &Jacobian<Fe2>) -> Jacobian<Fe2> {
        Jacobian {
            x: p.x,
            y: self.ext.neg(&p.y),
            z: p.z,
        }
    }

    /// Checks the order of a point of the twist: it is right exactly if the map
    /// `psi` multiplies the point by x. See Scott, "A note on group membership
    /// tests for G1, G2 and GT on BLS pairing-friendly curves".
    fn check_order_g2(&self, p: &Jacobian<Fe2>) -> Result<(), InvalidInput> {
        let curve = self.g2();
        if curve.is_infinity(p) {
            return Ok(());
        }
        let left = self.psi(p);
        let right = self.negative(&curve.mul(p, &[X]));
        if curve.is_infinity(&right) {
            return Err(InvalidInput);
        }
        // Both are compared without a division.
        let e = &self.ext;
        let (zz_left, zz_right) = (e.mul(&left.z, &left.z), e.mul(&right.z, &right.z));
        let same_x = e.mul(&left.x, &zz_right) == e.mul(&right.x, &zz_left);
        let same_y = e.mul(&left.y, &e.mul(&right.z, &zz_right))
            == e.mul(&right.y, &e.mul(&left.z, &zz_left));
        if same_x && same_y {
            Ok(())
        } else {
            Err(InvalidInput)
        }
    }

    /// A point of G1 times a number, as a sum of two products with numbers of
    /// half the length: the number is a + b X^2, and (BETA x, -y) is X^2 times
    /// the point.
    fn split_g1(&self, point: &Affine<Fe>, number: &Short, terms: &mut Vec<(Affine<Fe>, Short)>) {
        let Some((x, y)) = point else {
            return;
        };
        let mut high = *number;
        let first = divide_by_x(&mut high);
        let second = divide_by_x(&mut high);
        let low = second as u128 * X as u128 + first as u128;
        terms.push((Some((*x, *y)), [low as u64, (low >> 64) as u64, 0, 0]));
        let f = &self.field;
        terms.push((Some((f.mul(x, &BETA), f.neg(y))), high));
    }

    /// A sum of products of points of G1 and numbers.
    pub(crate) fn sum_g1(&self, terms: &[(Affine<Fe>, Short)]) -> Jacobian<Fe> {
        let curve = self.g1();
        // With many terms, twice as many of half the length take as long.
        if terms.len() > 64 {
            return curve.sum_of_products(terms);
        }
        let mut halves = Vec::with_capacity(2 * terms.len());
        let mut once = curve.infinity();
        for (point, number) in terms {
            // The numbers one and zero take no table.
            match (point, number) {
                (_, [0, 0, 0, 0]) => {}
                (Some(point), [1, 0, 0, 0]) => {
                    once = curve.add(&once, &curve.jacobian(&Some(*point)))
                }
                _ => self.split_g1(point, number, &mut halves),
            }
        }
        curve.add(&once, &curve.sum_of_short_products(&halves, 132))
    }

    /// A point of G2 times a number, as a sum of five products with numbers
    /// below 2^64: the digits of the number to the base X, with the point
    /// after `psi` was used as often as the digit's place says. Each use
    /// multiplies by minus X.
    fn split_g2(&self, point: &Affine<Fe2>, number: &Short, terms: &mut Vec<(Affine<Fe2>, Short)>) {
        let Some((x, y)) = point else {
            return;
        };
        let e = &self.ext;
        let (mut x, mut y) = (*x, *y);
        let mut rest = *number;
        let mut i = 0;
        while i < 5 {
            let digit = divide_by_x(&mut rest);
            terms.push((Some((x, y)), [digit, 0, 0, 0]));
            x = e.mul(&e.conjugate(&x), &PSI_X);
            y = e.neg(&e.mul(&e.conjugate(&y), &PSI_Y));
            i += 1;
        }
    }

    // The precompiled contracts. Each takes input of a length that its caller
    // has checked.

    /// Adds two points, in 256 bytes.
    pub fn g1_add(&self, input: &[u8]) -> Result<Vec<u8>, InvalidInput> {
        let curve = self.g1();
        let p = curve.jacobian(&self.read_g1(&input[..128])?);
        let q = curve.jacobian(&self.read_g1(&input[128..256])?);
        Ok(self.write_g1(&curve.add(&p, &q)))
    }

    /// Adds two points, in 512 bytes.
    pub fn g2_add(&self, input: &[u8]) -> Result<Vec<u8>, InvalidInput> {
        let curve = self.g2();
        let p = curve.jacobian(&self.read_g2(&input[..256])?);
        let q = curve.jacobian(&self.read_g2(&input[256..512])?);
        Ok(self.write_g2(&curve.add(&p, &q)))
    }

    /// Adds products of points and numbers, in 160 bytes each.
    pub fn g1_msm(&self, input: &[u8]) -> Result<Vec<u8>, InvalidInput> {
        let curve = self.g1();
        let mut terms = Vec::with_capacity(input.len() / 160);
        let mut at = 0;
        while at < input.len() {
            let point = self.read_g1(&input[at..at + 128])?;
            self.check_order_g1(&curve.jacobian(&point))?;
            terms.push((point, from_be_bytes(&input[at + 128..at + 160])));
            at += 160;
        }
        Ok(self.write_g1(&self.sum_g1(&terms)))
    }

    /// Adds products of points and numbers, in 288 bytes each.
    pub fn g2_msm(&self, input: &[u8]) -> Result<Vec<u8>, InvalidInput> {
        let curve = self.g2();
        let mut terms = Vec::with_capacity(input.len() / 288 * 5);
        let mut at = 0;
        while at < input.len() {
            let point = self.read_g2(&input[at..at + 256])?;
            self.check_order_g2(&curve.jacobian(&point))?;
            let scalar: Short = from_be_bytes(&input[at + 256..at + 288]);
            self.split_g2(&point, &scalar, &mut terms);
            at += 288;
        }
        Ok(self.write_g2(&curve.sum_of_short_products(&terms, 64)))
    }

    /// Whether the product of the pairings of all pairs is one. Each pair has
    /// 384 bytes.
    pub fn pairing(&self, input: &[u8]) -> Result<bool, InvalidInput> {
        let mut pairs = Vec::new();
        let mut at = 0;
        while at < input.len() {
            let p = self.read_g1(&input[at..at + 128])?;
            self.check_order_g1(&self.g1().jacobian(&p))?;
            let q = self.read_g2(&input[at + 128..at + 384])?;
            pairs.push((p, q));
            at += 384;
        }
        self.product_is_one(&pairs)
    }

    pub fn map_to_g1(&self, input: &[u8]) -> Result<Vec<u8>, InvalidInput> {
        let u = self.read_field(&input[..64])?;
        let curve = self.g1();
        let point = curve.jacobian(&mapping::map_to_g1(&self.field, &u));
        // 1 - x clears the cofactor.
        Ok(self.write_g1(&curve.mul(&point, &[X + 1])))
    }

    pub fn map_to_g2(&self, input: &[u8]) -> Result<Vec<u8>, InvalidInput> {
        let u = self.read_extension(&input[..128])?;
        let curve = self.g2();
        let point = curve.jacobian(&mapping::map_to_g2(&self.ext, &u));
        Ok(self.write_g2(&self.clear_cofactor_g2(&point)))
    }

    /// Multiplies a point of the twist by the number h_eff of RFC 9380, which
    /// leads into G2. This is the way of the RFC's appendix G.3, by Budroni
    /// and Pintore: with x for the curve's parameter, it is
    /// (x^2 - x - 1) P + (x - 1) psi(P) + psi(psi(2 P)).
    fn clear_cofactor_g2(&self, p: &Jacobian<Fe2>) -> Jacobian<Fe2> {
        let curve = self.g2();
        let times_x = |q: &Jacobian<Fe2>| self.negative(&curve.mul(q, &[X]));
        let t1 = times_x(p);
        let t2 = self.psi(p);
        let t3 = self.psi(&self.psi(&curve.double(p)));
        let t3 = curve.add(&t3, &self.negative(&t2));
        let t2 = times_x(&curve.add(&t1, &t2));
        let t3 = curve.add(&t3, &t2);
        let t3 = curve.add(&t3, &self.negative(&t1));
        curve.add(&t3, &self.negative(p))
    }

    /// Whether the product of the pairings is one. The points of the curve must have the
    /// right order. If one of the twist doesn't, that is an error.
    pub(crate) fn product_is_one(
        &self,
        pairs: &[(Affine<Fe>, Affine<Fe2>)],
    ) -> Result<bool, InvalidInput> {
        let e = &self.ext;
        let tower = self.tower();
        let mut points = Vec::with_capacity(pairs.len());
        let mut scaled = Vec::with_capacity(pairs.len());
        for (p, q) in pairs {
            match (p, q) {
                (Some(p), Some(q)) => {
                    points.push(*q);
                    scaled.push(tower.scaled(p));
                }
                _ => self.check_order_g2(&self.g2().jacobian(q))?,
            }
        }
        let found = tower.miller_loop(X as u128, &points, &scaled);
        let (product, ends) = found.ok_or(InvalidInput)?;
        // The loop has multiplied each point by minus x, so this is what `check_order_g2` does.
        for (q, end) in points.iter().zip(&ends) {
            let opposite = (
                e.mul(&e.conjugate(&q.0), &PSI_X),
                e.neg(&e.mul(&e.conjugate(&q.1), &PSI_Y)),
            );
            if *end != opposite {
                return Err(InvalidInput);
            }
        }
        Ok(is_one(&tower, &product))
    }

    /// The same for points of G2 whose lines are known.
    pub(crate) fn product_of_is_one(&self, pairs: &[(Affine<Fe>, &Lines)]) -> bool {
        let tower = self.tower();
        let mut both = Vec::with_capacity(pairs.len());
        for (p, lines) in pairs {
            if let Some(p) = p {
                both.push((*lines, *p));
            }
        }
        is_one(&tower, &tower.miller_loop_of(X as u128, &both))
    }

    /// The lines of a point of the right order.
    pub(crate) fn lines(&self, point: &(Fe2, Fe2)) -> Lines {
        self.tower().lines(X as u128, point)
    }

    fn tower(&self) -> Tower<6> {
        Tower::new(self.ext, Twist::Multiplied, 1, BLS12381_GAMMA)
    }
}

/// Whether the pairings are one of which Miller's loop has given the product.
fn is_one(tower: &Tower<6>, product: &Fe12<6>) -> bool {
    // The loop's count is minus x. That inverts each factor, which
    // doesn't matter for a comparison with one.
    hard_power(tower, &tower.easy_power(product)) == tower.one()
}

/// The power 3 (p^4 - p^2 + 1) / r, which is
/// (x - 1)^2 (x + p) (x^2 + p^2 - 1) + 3. The factor of three doesn't divide
/// r, so the result is one exactly if it is without the factor.
fn hard_power(tower: &Tower<6>, f: &Fe12<6>) -> Fe12<6> {
    // On elements like these, conjugation inverts, and x is negative.
    let to_x = |a: &Fe12<6>| tower.conjugate(&tower.pow_unitary(a, X, 1));
    let to_x_minus_one = |a: &Fe12<6>| tower.mul(&to_x(a), &tower.conjugate(a));
    let a = to_x_minus_one(&to_x_minus_one(f));
    let b = tower.mul(&to_x(&a), &tower.frobenius(&a));
    let squared = tower.frobenius(&tower.frobenius(&b));
    let c = tower.mul(&tower.mul(&to_x(&to_x(&b)), &squared), &tower.conjugate(&b));
    let cube = tower.mul(&tower.square_unitary(f), f);
    tower.mul(&c, &cube)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::G2_H_EFF;
    use hashes::sha256;

    /// The number of points of the twist, divided by the order and by 169.
    const REST_OF_COFACTOR: [u64; 8] = [
        0x3336b3150941cfdd,
        0xedf4046db800a837,
        0x45e0aef29c5e8629,
        0x5a5b213dcb710859,
        0x81be2a9b0c648304,
        0x60a5f9bdc250555d,
        0xd5a3c5663541d68b,
        0x0008d5fc7522f6c4,
    ];

    fn field_bytes(seed: u64) -> Vec<u8> {
        let mut out = vec![0u8; 64];
        out[17..32].copy_from_slice(&sha256(&seed.to_be_bytes())[..15]);
        out[32..].copy_from_slice(&sha256(&((seed + 1) << 32).to_be_bytes()));
        out
    }

    fn number(seed: u64) -> Short {
        match seed % 7 {
            0 => [u64::MAX; 4],
            5 => [1, 0, 0, 0],
            6 => [0; 4],
            1 => [seed, 0, 0, 0],
            _ => from_be_bytes(&sha256(&seed.to_le_bytes())),
        }
    }

    /// A point of the twist that is mostly not in G2.
    fn twist_point(curves: &Bls12381, seed: u64) -> Affine<Fe2> {
        let bytes = [field_bytes(seed), field_bytes(seed + 1000)].concat();
        let u = curves.read_extension(&bytes).unwrap();
        mapping::map_to_g2(&curves.ext, &u)
    }

    #[test]
    fn has_the_constants_of_the_tower() {
        let curves = Bls12381::new();
        let e = &curves.ext;
        let gamma = Tower::powers(e, 1);
        assert!(gamma == BLS12381_GAMMA);
        assert!(e.mul(&PSI_X, &gamma[2]) == e.one() && e.mul(&PSI_Y, &gamma[3]) == e.one());
    }

    #[test]
    fn clears_the_cofactor_as_the_long_way() {
        let curves = Bls12381::new();
        let curve = curves.g2();
        for seed in 0..20 {
            let point = curve.jacobian(&twist_point(&curves, seed));
            let slow = curve.mul(&point, &G2_H_EFF);
            let fast = curves.clear_cofactor_g2(&point);
            assert_eq!(curve.affine(&fast), curve.affine(&slow), "{seed}");
            assert!(curve.affine(&fast).is_some());
        }
    }

    #[test]
    fn checks_the_order_in_g2_as_the_long_way() {
        let curves = Bls12381::new();
        let curve = curves.g2();
        let (mut inside, mut outside) = (0, 0);
        for seed in 0..40 {
            let mut point = curve.jacobian(&twist_point(&curves, seed));
            // Every second one is in G2, and some of the others have a small order
            // or one that is a multiple of the right one.
            match seed % 4 {
                0 | 2 => point = curves.clear_cofactor_g2(&point),
                1 => point = curve.mul(&point, &SCALARS.modulus),
                _ if seed % 8 == 3 => {
                    // This one has the order 13, so that the loop would divide by zero.
                    point = curve.mul(&point, &SCALARS.modulus);
                    point = curve.mul(&point, &REST_OF_COFACTOR);
                }
                _ => {}
            }
            let point = curve.jacobian(&curve.affine(&point));
            let slow = curve.is_infinity(&curve.mul(&point, &SCALARS.modulus));
            assert_eq!(curves.check_order_g2(&point).is_ok(), slow, "{seed}");
            let q = curve.affine(&point);
            for p in [None, Some(curves.generator1())] {
                let found = curves.product_is_one(&[(p, q)]);
                let is_one = p.is_none() || q.is_none();
                let expected = if slow { Ok(is_one) } else { Err(InvalidInput) };
                assert_eq!(found, expected, "{seed}");
            }
            if slow {
                inside += 1;
            } else {
                outside += 1;
            }
        }
        assert!(inside >= 20 && outside >= 10, "{inside} {outside}");
    }

    #[test]
    fn adds_products_in_g2_as_one_by_one() {
        let curves = Bls12381::new();
        let curve = curves.g2();
        for count in [0u64, 1, 2, 3, 7, 8, 40] {
            let mut input = Vec::new();
            let mut sum = curve.infinity();
            for i in 0..count {
                let seed = 100 * count + i;
                let point = curves.clear_cofactor_g2(&curve.jacobian(&twist_point(&curves, seed)));
                // Some points come twice, and one is at infinity.
                let point = if i == 5 { curve.infinity() } else { point };
                let scalar = number(seed / 2);
                sum = curve.add(&sum, &curve.mul(&point, &scalar));
                input.extend(curves.write_g2(&point));
                for limb in scalar.iter().rev() {
                    input.extend(limb.to_be_bytes());
                }
                if i == 3 {
                    input.extend(input.clone());
                    sum = curve.double(&sum);
                }
            }
            assert_eq!(
                curves.g2_msm(&input).unwrap(),
                curves.write_g2(&sum),
                "{count}"
            );
        }
    }

    #[test]
    fn adds_products_in_g1_as_one_by_one() {
        let curves = Bls12381::new();
        let curve = curves.g1();
        for count in [0u64, 1, 2, 3, 7, 8, 17, 40] {
            let mut input = Vec::new();
            let mut sum = curve.infinity();
            for i in 0..count {
                let seed = 100 * count + i;
                let u = curves.read_field(&field_bytes(seed)).unwrap();
                let point = curve.jacobian(&mapping::map_to_g1(&curves.field, &u));
                let point = curve.mul(&point, &[X + 1]);
                let point = if i == 5 { curve.infinity() } else { point };
                let scalar = number(seed / 2);
                sum = curve.add(&sum, &curve.mul(&point, &scalar));
                input.extend(curves.write_g1(&point));
                for limb in scalar.iter().rev() {
                    input.extend(limb.to_be_bytes());
                }
                if i == 3 {
                    input.extend(input.clone());
                    sum = curve.double(&sum);
                }
            }
            assert_eq!(
                curves.g1_msm(&input).unwrap(),
                curves.write_g1(&sum),
                "{count}"
            );
        }
    }
}
