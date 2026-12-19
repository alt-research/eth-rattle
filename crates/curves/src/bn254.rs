// The curve of the precompiled contracts at 6, 7 and 8, which EIP-196 and
// EIP-197 call alt_bn128.

use crate::InvalidInput;
use crate::field::{Arithmetic, Extension, Field, Pair, SHORT_ZERO, Short, from_be_bytes};
use crate::pairing::{Tower, Twist};
use crate::point::{Affine, Curve};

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
const ORDER: [u64; 4] = [
    0x43e1f593f0000001,
    0x2833e84879b97091,
    0xb85045b68181585d,
    0x30644e72e131a029,
];

/// 6 x + 2 for the curve's parameter x.
const LOOP_COUNT: u128 = 29793968203157093288;

/// (p^4 - p^2 + 1) / r.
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
        let point = curve.jacobian(&Some((x, y)));
        if !curve.is_infinity(&curve.mul(&point, &ORDER)) {
            return Err(InvalidInput);
        }
        Ok(Some((x, y)))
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
        let curve = self.g1();
        let p = curve.jacobian(&self.read_g1(&input[..64])?);
        let scalar: Short = from_be_bytes(&input[64..96]);
        Ok(self.write_g1(&curve.affine(&curve.mul(&p, &scalar))))
    }

    /// Whether the product of the pairings of all pairs is one. Each pair has
    /// 192 bytes.
    pub fn pairing(&self, input: &[u8]) -> Result<bool, InvalidInput> {
        let e = &self.ext;
        let tower = Tower::new(self.ext, Twist::Divided, e.small(9, 1));
        let mut product = tower.one();
        let mut at = 0;
        while at < input.len() {
            let p = self.read_g1(&input[at..at + 64])?;
            let q = self.read_g2(&input[at + 64..at + 192])?;
            at += 192;
            let (Some(p), Some(q)) = (p, q) else {
                continue;
            };
            let (mut f, mut t) = tower.miller_loop(LOOP_COUNT, &q, &p);
            // Two more steps, with q to the powers p and -p^2.
            let frobenius = |point: &(Pair<4>, Pair<4>)| {
                (
                    e.mul(&e.conjugate(&point.0), &tower.gamma[2]),
                    e.mul(&e.conjugate(&point.1), &tower.gamma[3]),
                )
            };
            let q1 = frobenius(&q);
            let q2 = frobenius(&q1);
            let minus_q2 = (q2.0, e.neg(&q2.1));
            f = tower.add_step(&f, &mut t, &q1, &p);
            f = tower.add_step(&f, &mut t, &minus_q2, &p);
            product = tower.mul(&product, &f);
        }
        let result = tower.pow(&tower.easy_power(&product), &HARD_EXPONENT);
        Ok(result == tower.one())
    }
}
