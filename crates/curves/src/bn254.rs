// The curve of the precompiled contracts at 6, 7 and 8, which EIP-196 and
// EIP-197 call alt_bn128.

use crate::InvalidInput;
use crate::constants::BN254_GAMMA;
use crate::field::{Arithmetic, Extension, Field, Pair, SHORT_ZERO, Short, from_be_bytes};
use crate::pairing::{Fe12, Scaled, Tower, Twist};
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
    top_inverse: 1337,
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
    top_inverse: 1337,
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

/// The twist's b, which is 3 / (9 + u).
const TWIST_B: Pair<4> = [
    [
        0x3bf938e377b802a8,
        0x020b1b273633535d,
        0x26b7edf049755260,
        0x2514c6324384a86d,
    ],
    [
        0x38e7ecccd1dcff67,
        0x65f0b37d93ce0d3e,
        0xd749d0dd22ac00aa,
        0x0141b9ce4a688d4d,
    ],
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

    fn g2(&self) -> Curve<'_, Extension<4>> {
        Curve {
            field: &self.ext,
            a: self.ext.zero(),
            b: TWIST_B,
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

    /// Reads a point of the twist from 128 bytes. It may have another order.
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
        let sum = match self.read_g1(&input[64..128])? {
            Some(q) => curve.add_affine(&p, &q),
            None => p,
        };
        Ok(self.write_g1(&curve.affine(&sum)))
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
        let (multiples, z) = curve.odd_multiples_over(point, 1 << (WIDTH - 2));
        let mut others = multiples.clone();
        for other in others.iter_mut() {
            other.0 = self.field.mul(&other.0, &BETA);
        }
        let [first, second] = SPLIT.apply(&SCALARS, number);
        let mut sum = curve.add_two([
            (&digits_modulo(&SCALARS, &first, WIDTH), &multiples),
            (&digits_modulo(&SCALARS, &second, WIDTH), &others),
        ]);
        // The multiples share this z, which was left out until now.
        sum.z = self.field.mul(&sum.z, &z);
        sum
    }

    /// Whether the product of the pairings of all pairs is one. Each pair has
    /// 192 bytes.
    pub fn pairing(&self, input: &[u8]) -> Result<bool, InvalidInput> {
        let tower = Tower::new(self.ext, Twist::Divided, 9, BN254_GAMMA);
        let mut points = Vec::with_capacity(input.len() / 192);
        let mut scaled = Vec::with_capacity(input.len() / 192);
        let mut at = 0;
        while at < input.len() {
            let p = self.read_g1(&input[at..at + 64])?;
            let q = self.read_g2(&input[at + 64..at + 192])?;
            at += 192;
            match (p, q) {
                (Some(p), Some(q)) => {
                    scaled.push(tower.scaled(&p));
                    points.push(q);
                }
                (None, Some(q)) if !self.has_order(&q) => return Err(InvalidInput),
                _ => {}
            }
        }
        let f = self.product(&tower, &points, &scaled).ok_or(InvalidInput)?;
        Ok(hard_power(&tower, &tower.easy_power(&f)) == tower.one())
    }

    /// The product of the pairings before the last power, or nothing if some point of the twist
    /// doesn't have the right order.
    ///
    /// What this works out shows that too. In the end it has
    ///   (6 x + 2) q + psi(q) - psi^2(q)
    /// for each point q. On the points of order r, `psi` multiplies by p, and r divides
    /// 6 x + 2 + p - p^2 + p^3. So this is -psi^3(q) for them. For any other point where it is
    /// so, 6 x + 2 + psi - psi^2 + psi^3 gives zero, and then the order divides the norm of
    /// that. But the norm and the number of points of the twist have only r in common.
    fn product(
        &self,
        tower: &Tower<4>,
        points: &[(Pair<4>, Pair<4>)],
        scaled: &[Scaled<4>],
    ) -> Option<Fe12<4>> {
        let e = &self.ext;
        let (f, mut ends) = tower.miller_loop(LOOP_COUNT, points, scaled)?;
        // Two more steps, with q to the powers p and -p^2.
        let mut first = Vec::with_capacity(points.len());
        let mut second = Vec::with_capacity(points.len());
        let mut wanted = Vec::with_capacity(points.len());
        for q in points {
            let q1 = self.psi(q);
            let q2 = self.psi(&q1);
            let q3 = self.psi(&q2);
            first.push(q1);
            second.push((q2.0, e.neg(&q2.1)));
            wanted.push((q3.0, e.neg(&q3.1)));
        }
        let f = tower.add_all(&f, &mut ends, &first, scaled)?;
        let f = tower.add_all(&f, &mut ends, &second, scaled)?;
        if ends == wanted { Some(f) } else { None }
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
    let to_x = |a: &Fe12<4>| tower.pow_unitary(a, X, 4);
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

    fn divided(number: &Short, by: u64) -> Short {
        let mut out = SHORT_ZERO;
        let mut rest = 0;
        for i in (0..4).rev() {
            let current = (rest as u128) << 64 | number[i] as u128;
            out[i] = (current / by as u128) as u64;
            rest = (current % by as u128) as u64;
        }
        assert_eq!(rest, 0);
        out
    }

    fn write_g2(curves: &Bn254, point: &(Pair<4>, Pair<4>)) -> Vec<u8> {
        let mut out = vec![0; 128];
        let parts = [point.0[1], point.0[0], point.1[1], point.1[0]];
        for (part, place) in parts.iter().zip(out.chunks_mut(32)) {
            curves.field.write(part, place);
        }
        out
    }

    #[test]
    fn has_the_constants_of_the_tower() {
        let curves = Bn254::new();
        assert!(Tower::powers(&curves.ext, 9) == BN254_GAMMA);
        let e = &curves.ext;
        assert!(e.mul(&TWIST_B, &e.small(9, 1)) == e.small(3, 0));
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
                _ if seed % 8 == 3 => {
                    // This one has the smallest order that there is, 10069.
                    point = curve.mul(&point, &SCALARS.modulus);
                    point = curve.mul(&point, &divided(&cofactor, 10069));
                }
                _ => {}
            }
            let Some(point) = curve.affine(&point) else {
                continue;
            };
            let long = curve.mul(&curve.jacobian(&Some(point)), &SCALARS.modulus);
            let slow = curve.is_infinity(&long);
            assert_eq!(curves.has_order(&point), slow, "{seed}");
            let g = (curves.field.small(1), curves.field.small(2));
            for p in [None, Some(g)] {
                let mut input = curves.write_g1(&p).to_vec();
                input.extend(write_g2(&curves, &point));
                let found = curves.pairing(&input);
                let expected = if slow {
                    Ok(p.is_none())
                } else {
                    Err(InvalidInput)
                };
                assert_eq!(found, expected, "{seed}");
                // Together with a right one, and with its opposite.
                input.extend(curves.write_g1(&p));
                input.extend(write_g2(&curves, &(point.0, curves.ext.neg(&point.1))));
                let expected = if slow { Ok(true) } else { Err(InvalidInput) };
                assert_eq!(curves.pairing(&input), expected, "{seed}");
            }
            if slow {
                // e(2 g, q) e(-g, 2 q) is one, and e(2 g, q) e(-g, q) isn't.
                let g1 = curves.g1();
                let twice_q = curve.affine(&curve.double(&curve.jacobian(&Some(point))));
                let twice_g = g1.affine(&g1.double(&g1.jacobian(&Some(g))));
                let minus_g = Some((g.0, curves.field.neg(&g.1)));
                for (other, expected) in [(twice_q.unwrap(), true), (point, false)] {
                    let mut input = curves.write_g1(&twice_g).to_vec();
                    input.extend(write_g2(&curves, &point));
                    input.extend(curves.write_g1(&minus_g));
                    input.extend(write_g2(&curves, &other));
                    assert_eq!(curves.pairing(&input), Ok(expected), "{seed}");
                }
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
            for width in 1..6 {
                for power in [0, 1, 2, 3, 77, X, u64::MAX] {
                    let slow = tower.pow(&unitary, &[power]);
                    assert!(tower.pow_unitary(&unitary, power, width) == slow, "{width}");
                }
            }
        }
    }
}
