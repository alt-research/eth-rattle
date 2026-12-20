// BLS12-381, in the encoding of EIP-2537.

use crate::InvalidInput;
use crate::constants::G2_H_EFF;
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
};
/// Minus the curve's parameter x.
const X: u64 = 0xd201000000010000;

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

    fn check_order_g2(&self, p: &Jacobian<Fe2>) -> Result<(), InvalidInput> {
        let curve = self.g2();
        if curve.is_infinity(&curve.mul(p, &SCALARS.modulus)) {
            Ok(())
        } else {
            Err(InvalidInput)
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
        let mut sum = curve.infinity();
        let mut at = 0;
        while at < input.len() {
            let p = curve.jacobian(&self.read_g1(&input[at..at + 128])?);
            self.check_order_g1(&p)?;
            let scalar: Short = from_be_bytes(&input[at + 128..at + 160]);
            sum = curve.add(&sum, &curve.mul(&p, &scalar));
            at += 160;
        }
        Ok(self.write_g1(&sum))
    }

    /// Adds products of points and numbers, in 288 bytes each.
    pub fn g2_msm(&self, input: &[u8]) -> Result<Vec<u8>, InvalidInput> {
        let curve = self.g2();
        let mut sum = curve.infinity();
        let mut at = 0;
        while at < input.len() {
            let p = curve.jacobian(&self.read_g2(&input[at..at + 256])?);
            self.check_order_g2(&p)?;
            let scalar: Short = from_be_bytes(&input[at + 256..at + 288]);
            sum = curve.add(&sum, &curve.mul(&p, &scalar));
            at += 288;
        }
        Ok(self.write_g2(&sum))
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
            self.check_order_g2(&self.g2().jacobian(&q))?;
            pairs.push((p, q));
            at += 384;
        }
        Ok(self.product_is_one(&pairs))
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
        Ok(self.write_g2(&curve.mul(&point, &G2_H_EFF)))
    }

    /// Whether the product of the pairings is one, for points of the right
    /// order.
    pub(crate) fn product_is_one(&self, pairs: &[(Affine<Fe>, Affine<Fe2>)]) -> bool {
        let tower = Tower::new(self.ext, Twist::Multiplied, self.ext.small(1, 1));
        let mut product = tower.one();
        for (p, q) in pairs {
            if let (Some(p), Some(q)) = (p, q) {
                let (f, _) = tower.miller_loop(X as u128, q, p);
                product = tower.mul(&product, &f);
            }
        }
        // The loop's count is minus x. That inverts each factor, which
        // doesn't matter for a comparison with one.
        hard_power(&tower, &tower.easy_power(&product)) == tower.one()
    }
}

/// The power 3 (p^4 - p^2 + 1) / r, which is
/// (x - 1)^2 (x + p) (x^2 + p^2 - 1) + 3. The factor of three doesn't divide
/// r, so the result is one exactly if it is without the factor.
fn hard_power(tower: &Tower<6>, f: &Fe12<6>) -> Fe12<6> {
    // On elements like these, conjugation inverts, and x is negative.
    let to_x = |a: &Fe12<6>| tower.conjugate(&tower.pow(a, &[X]));
    let to_x_minus_one = |a: &Fe12<6>| tower.mul(&to_x(a), &tower.conjugate(a));
    let a = to_x_minus_one(&to_x_minus_one(f));
    let b = tower.mul(&to_x(&a), &tower.frobenius(&a));
    let squared = tower.frobenius(&tower.frobenius(&b));
    let c = tower.mul(&tower.mul(&to_x(&to_x(&b)), &squared), &tower.conjugate(&b));
    let cube = tower.mul(&tower.mul(f, f), f);
    tower.mul(&c, &cube)
}
