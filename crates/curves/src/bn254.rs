// The curve of the precompiled contracts at 6, 7 and 8, which EIP-196 and
// EIP-197 call alt_bn128.

use crate::InvalidInput;
use crate::constants::BN254_GAMMA;
use crate::field::{Arithmetic, Extension, Field, Pair, SHORT_ZERO, Short, from_be_bytes};
use crate::pairing::{Fe12, Tower, Twist};
use crate::point::{Affine, Curve, Jacobian, digits_modulo};
use crate::split::Split;

/// The field of the coordinates.
pub(crate) const FIELD: Field<4> = Field {
    modulus: [
        0x3c208c16d87cfd47,
        0x97816a916871ca8d,
        0xb85045b68181585d,
        0x30644e72e131a029,
    ],
    factor: 0x87d20782e4866389,
    one: [
        0xd35d438dc58f0d9d,
        0x0a78eb28f5c70b3d,
        0x666ea36f7879462c,
        0x0e0a77c19a07df2f,
    ],
    radix_squared: [
        0xf32cfc5b538afa89,
        0xb5e71911d44501fb,
        0x47ab1eff0a417ff6,
        0x06d89f71cab8351f,
    ],
};
/// The numbers modulo the group's order.
pub(crate) const SCALARS: Field<4> = Field {
    modulus: [
        0x43e1f593f0000001,
        0x2833e84879b97091,
        0xb85045b68181585d,
        0x30644e72e131a029,
    ],
    factor: 0xc2e1f593efffffff,
    one: [
        0xac96341c4ffffffb,
        0x36fc76959f60cd29,
        0x666ea36f7879462e,
        0x0e0a77c19a07df2f,
    ],
    radix_squared: [
        0x1bb8e645ae216da7,
        0x53fe3ab1e35c59e3,
        0x8c49833d53bb8085,
        0x0216d0b17f4e44a5,
    ],
};

/// The endomorphism that multiplies the x of a point by BETA.
const SPLIT: Split = Split {
    lambda: [
        0x8b17ea66b99c90dd,
        0x5bfc41088d8daaa7,
        0xb3c4d79d41a91758,
        0x0000000000000000,
    ],
    shares: [
        [0x6eb9c714773a6ef3, 0xd91d232ec7e0b3d7, 2, 0],
        [
            0xa5e38cfb5eaa26da,
            0x7a7bd9d4391eb18d,
            0x4ccef014a773d2cf,
            2,
        ],
    ],
    seconds: [
        [0x8211bbeb7d4f1128, 0x6f4d8248eeb859fc, 0, 0],
        [
            0xba0ed02b5b2dec1e,
            0x2833e84879b97090,
            0xb85045b68181585d,
            0x30644e72e131a029,
        ],
    ],
};
/// In Montgomery form.
const BETA: Short = [
    0x71930c11d782e155,
    0xa6bb947cffbe3323,
    0xaa303344d4741444,
    0x2c3b3f0d26594943,
];
/// How many bits the digits of a number have.
const WIDTH: usize = 5;

/// The curve's parameter x.
const X: u64 = 4965661367192848881;

/// 6 x + 2 for the curve's parameter x.
const LOOP_COUNT: u128 = 29793968203157093288;

/// (p^4 - p^2 + 1) / r.
#[cfg(test)]
const HARD_EXPONENT: [u64; 12] = [
    0xe81bb482ccdf42b1,
    0x5abf5cc4f49c36d4,
    0xf1154e7e1da014fd,
    0xdcc7b44c87cdbacf,
    0xaaa441e3954bcf8a,
    0x6b887d56d5095f23,
    0x79581e16f3fd90c6,
    0x3b1b1355d189227d,
    0x4e529a5861876f6b,
    0x6c0eb522d5b12278,
    0x331ec15183177faf,
    0x01baaa710b0759ad,
];

pub struct Bn254 {
    field: Field<4>,
    ext: Extension<4>,
}

impl Default for Bn254 {
    fn default() -> Bn254 {
        Bn254::new()
    }
}

impl Bn254 {
    pub fn new() -> Bn254 {
        let field = FIELD;
        Bn254 {
            field,
            ext: Extension { base: field },
        }
    }

    fn g1(&self) -> Curve<'_, Field<4>> {
        Curve {
            field: &self.field,
            a: SHORT_ZERO,
            b: self.field.small(3),
        }
    }

    /// The twist, with b = 3 / (9 + u).
    fn g2(&self) -> Curve<'_, Extension<4>> {
        let e = &self.ext;
        Curve {
            field: e,
            a: e.zero(),
            b: e.mul(&e.small(3, 0), &e.invert(&e.small(9, 1))),
        }
    }

    /// Reads 64 bytes.
    fn read_g1(&self, input: &[u8]) -> Result<Affine<Short>, InvalidInput> {
        let x = self.field.read(&input[..32]).ok_or(InvalidInput)?;
        let y = self.field.read(&input[32..64]).ok_or(InvalidInput)?;
        if x == SHORT_ZERO && y == SHORT_ZERO {
            return Ok(None);
        }
        if !self.g1().contains(&x, &y) {
            return Err(InvalidInput);
        }
        Ok(Some((x, y)))
    }

    fn read_extension(&self, input: &[u8]) -> Result<Pair<4>, InvalidInput> {
        // The imaginary part comes first.
        let c1 = self.field.read(&input[..32]).ok_or(InvalidInput)?;
        let c0 = self.field.read(&input[32..64]).ok_or(InvalidInput)?;
        Ok([c0, c1])
    }

    /// Reads 128 bytes, and checks that the point has the right order.
    fn read_g2(&self, input: &[u8]) -> Result<Affine<Pair<4>>, InvalidInput> {
        let x = self.read_extension(&input[..64])?;
        let y = self.read_extension(&input[64..128])?;
        if x == self.ext.zero() && y == self.ext.zero() {
            return Ok(None);
        }
        let curve = self.g2();
        if !curve.contains(&x, &y) {
            return Err(InvalidInput);
        }
        if !self.has_order(&(x, y)) {
            return Err(InvalidInput);
        }
        Ok(Some((x, y)))
    }

    /// The map of the twist that is (x, y) -> (x^p, y^p) on the curve, by powers
    /// of (9 + u)^((p - 1) / 6).
    fn psi(&self, point: &(Pair<4>, Pair<4>)) -> (Pair<4>, Pair<4>) {
        let e = &self.ext;
        (
            e.mul(&e.conjugate(&point.0), &BN254_GAMMA[2]),
            e.mul(&e.conjugate(&point.1), &BN254_GAMMA[3]),
        )
    }

    /// Whether a point of the twist has the order r of the groups.
    ///
    /// On the twist, the map `psi` has psi^2 - t psi + p = 0 for the trace t,
    /// which is 6 x^2 + 1. If psi multiplies a point by 6 x^2, that makes
    /// p - 6 x^2 times the point zero, and this number is r. And on the points
    /// of order r, `psi` multiplies by p, which is 6 x^2 modulo r.
    fn has_order(&self, point: &(Pair<4>, Pair<4>)) -> bool {
        let e = &self.ext;
        let curve = self.g2();
        let factor = 6 * (X as u128) * (X as u128);
        let limbs = [factor as u64, (factor >> 64) as u64];
        let product = curve.mul(&curve.jacobian(&Some(*point)), &limbs);
        if curve.is_infinity(&product) {
            return false;
        }
        let (x, y) = self.psi(point);
        let zz = e.mul(&product.z, &product.z);
        product.x == e.mul(&x, &zz) && product.y == e.mul(&y, &e.mul(&product.z, &zz))
    }

    fn write_g1(&self, p: &Affine<Short>) -> [u8; 64] {
        let mut out = [0u8; 64];
        if let Some((x, y)) = p {
            self.field.write(x, &mut out[..32]);
            self.field.write(y, &mut out[32..]);
        }
        out
    }

    /// Adds the two points in 128 bytes.
    pub fn add(&self, input: &[u8]) -> Result<[u8; 64], InvalidInput> {
        let curve = self.g1();
        let p = curve.jacobian(&self.read_g1(&input[..64])?);
        let q = curve.jacobian(&self.read_g1(&input[64..128])?);
        Ok(self.write_g1(&curve.affine(&curve.add(&p, &q))))
    }

    /// Multiplies the point in the first 64 bytes by the number in the next
    /// 32.
    pub fn mul(&self, input: &[u8]) -> Result<[u8; 64], InvalidInput> {
        let Some(point) = self.read_g1(&input[..64])? else {
            return Ok([0; 64]);
        };
        // All points of the curve have the group's order.
        let number = SCALARS.reduced(&from_be_bytes(&input[64..96]));
        let curve = self.g1();
        Ok(self.write_g1(&curve.affine(&self.multiple(&point, &number))))
    }

    fn multiple(&self, point: &(Short, Short), number: &Short) -> Jacobian<Short> {
        let curve = self.g1();
        let multiples = curve.odd_multiples(point, 1 << (WIDTH - 2));
        let mut others = multiples.clone();
        for other in others.iter_mut() {
            other.0 = self.field.mul(&other.0, &BETA);
        }
        let [first, second] = SPLIT.apply(&SCALARS, number);
        curve.add_two([
            (&digits_modulo(&SCALARS, &first, WIDTH), &multiples),
            (&digits_modulo(&SCALARS, &second, WIDTH), &others),
        ])
    }

    /// Whether the product of the pairings of all pairs is one. Each pair has
    /// 192 bytes.
    pub fn pairing(&self, input: &[u8]) -> Result<bool, InvalidInput> {
        let e = &self.ext;
        let tower = Tower::new(self.ext, Twist::Divided, 9, BN254_GAMMA);
        let mut pairs = Vec::with_capacity(input.len() / 192);
        let mut at = 0;
        while at < input.len() {
            let p = self.read_g1(&input[at..at + 64])?;
            let q = self.read_g2(&input[at + 64..at + 192])?;
            at += 192;
            if let (Some(p), Some(q)) = (p, q) {
                pairs.push((q, p));
            }
        }
        let (mut f, ends) = tower.miller_loop(LOOP_COUNT, &pairs);
        for (end, (q, p)) in ends.iter().zip(&pairs) {
            // Two more steps, with q to the powers p and -p^2.
            let mut t = *end;
            let q1 = self.psi(q);
            let q2 = self.psi(&q1);
            let minus_q2 = (q2.0, e.neg(&q2.1));
            let p = tower.scaled(p);
            f = tower.add_step(&f, &mut t, &q1, &p);
            f = tower.add_step(&f, &mut t, &minus_q2, &p);
        }
        Ok(hard_power(&tower, &tower.easy_power(&f)) == tower.one())
    }
}

/// The power (p^4 - p^2 + 1) / r of an element that conjugation inverts, with
/// three powers of x. The way is from Scott, Benger, Charlemagne, Dominguez
/// Perez and Kachisa, "On the final exponentiation for calculating pairings on
/// ordinary elliptic curves".
fn hard_power(tower: &Tower<4>, f: &Fe12<4>) -> Fe12<4> {
    let mul = |a: &Fe12<4>, b: &Fe12<4>| tower.mul(a, b);
    let square = |a: &Fe12<4>| tower.square_unitary(a);
    let to_p = |a: &Fe12<4>| tower.frobenius(a);
    let to_x = |a: &Fe12<4>| tower.pow_unitary(a, &[X]);
    let fp = to_p(f);
    let fp2 = to_p(&fp);
    let fp3 = to_p(&fp2);
    let fu = to_x(f);
    let fu2 = to_x(&fu);
    let fu3 = to_x(&fu2);
    let fu2p = to_p(&fu2);
    let y0 = mul(&mul(&fp, &fp2), &fp3);
    let y1 = tower.conjugate(f);
    let y2 = to_p(&fu2p);
    let y3 = tower.conjugate(&to_p(&fu));
    let y4 = tower.conjugate(&mul(&fu, &fu2p));
    let y5 = tower.conjugate(&fu2);
    let y6 = tower.conjugate(&mul(&fu3, &to_p(&fu3)));
    let t0 = mul(&mul(&square(&y6), &y4), &y5);
    let t1 = mul(&mul(&y3, &y5), &t0);
    let t0 = mul(&t0, &y2);
    let t1 = square(&mul(&square(&t1), &t0));
    let t0 = mul(&t1, &y1);
    let t1 = mul(&t1, &y0);
    mul(&square(&t0), &t1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hashes::sha256;

    fn element(curves: &Bn254, seed: u64) -> Pair<4> {
        let f = &curves.field;
        let part = |i: u64| f.reduced(&from_be_bytes(&sha256(&(seed * 2 + i).to_be_bytes())));
        [part(0), part(1)]
    }

    /// A point of the twist, which is hardly ever of the right order.
    fn twist_point(curves: &Bn254, seed: u64) -> (Pair<4>, Pair<4>) {
        let e = &curves.ext;
        let curve = curves.g2();
        let mut x = element(curves, seed);
        loop {
            if let Some(y) = e.sqrt(&curve.right_side(&x)) {
                return (x, y);
            }
            x = e.add(&x, &e.one());
        }
    }

    #[test]
    fn has_the_constants_of_the_tower() {
        let curves = Bn254::new();
        assert!(Tower::powers(&curves.ext, 9) == BN254_GAMMA);
    }

    /// The split and the digits give what doubling and adding bit by bit gives.
    #[test]
    fn multiples_are_right() {
        let curves = Bn254::new();
        let curve = curves.g1();
        let mut numbers = vec![SHORT_ZERO, [1, 0, 0, 0], [16, 0, 0, 0], SPLIT.lambda];
        for change in [1, 2, 16, 17] {
            let mut number = SCALARS.modulus;
            number[0] -= change;
            numbers.push(number);
        }
        // Above the order.
        numbers.push([u64::MAX; 4]);
        for seed in 0..40u64 {
            numbers.push(from_be_bytes(&sha256(&seed.to_be_bytes())));
        }
        let g = (curves.field.small(1), curves.field.small(2));
        let mut point = g;
        for (i, number) in numbers.iter().enumerate() {
            let scalar = SCALARS.reduced(number);
            for part in SPLIT.apply(&SCALARS, &scalar) {
                let is_short = |part: &Short| SCALARS.value(part)[2..] == [0, 0];
                assert!(is_short(&part) || is_short(&SCALARS.neg(&part)));
            }
            let slow = curve.affine(&curve.mul(&curve.jacobian(&Some(point)), number));
            let mut input = curves.write_g1(&Some(point)).to_vec();
            for limb in number.iter().rev() {
                input.extend_from_slice(&limb.to_be_bytes());
            }
            assert_eq!(curves.mul(&input), Ok(curves.write_g1(&slow)), "{i}");
            point = slow.unwrap_or(g);
        }
        assert_eq!(curves.mul(&[0; 96]), Ok([0; 64]));
    }

    #[test]
    fn checks_the_order_as_the_long_way() {
        let curves = Bn254::new();
        let curve = curves.g2();
        // The number of points of the twist is r (2 p - r).
        let (twice, _) = crate::field::raw_add(&FIELD.modulus, &FIELD.modulus);
        let (cofactor, _) = crate::field::raw_sub(&twice, &SCALARS.modulus);
        let (mut inside, mut outside) = (0, 0);
        for seed in 0..40 {
            let mut point = curve.jacobian(&Some(twist_point(&curves, seed)));
            match seed % 4 {
                0 | 2 => point = curve.mul(&point, &cofactor),
                1 => point = curve.mul(&point, &SCALARS.modulus),
                _ => {}
            }
            let Some(point) = curve.affine(&point) else {
                continue;
            };
            let long = curve.mul(&curve.jacobian(&Some(point)), &SCALARS.modulus);
            let slow = curve.is_infinity(&long);
            assert_eq!(curves.has_order(&point), slow, "{seed}");
            if slow {
                inside += 1;
            } else {
                outside += 1;
            }
        }
        assert!(inside >= 20 && outside >= 10, "{inside} {outside}");
    }

    #[test]
    fn takes_the_last_power_as_the_long_way() {
        let curves = Bn254::new();
        let tower = Tower::new(curves.ext, Twist::Divided, 9, BN254_GAMMA);
        for seed in 0..5 {
            let mut any = tower.one();
            for (i, part) in any.iter_mut().enumerate() {
                *part = element(&curves, 100 * seed + i as u64);
            }
            let unitary = tower.easy_power(&any);
            let slow = tower.pow(&unitary, &HARD_EXPONENT);
            assert!(hard_power(&tower, &unitary) == slow, "{seed}");
            assert!(tower.square_unitary(&unitary) == tower.mul(&unitary, &unitary));
            assert!(tower.pow_unitary(&unitary, &[X]) == tower.pow(&unitary, &[X]));
        }
    }
}
