// Splitting a number in two with half as many bits, for curves on which some number `lambda`
// times a point is easy to find: for these curves, it is the point with its x times a cube root
// of one. Then `a` times a point and `b` times that other point need half as many doublings.

use crate::field::{AnyField, Arithmetic, SHORT_ZERO, Short};

/// What it takes to find `a + lambda b` for a number.
///
/// All constants but `lambda` come from a short basis (a1, b1), (a2, b2) of the pairs for which
/// a + lambda b is a multiple of the order.
pub(crate) struct Split {
    pub lambda: Short,
    /// How much of each vector of the basis is in a number, times 2^320.
    pub shares: [Short; 2],
    /// What to add to `b` for each of them, modulo the order.
    pub seconds: [Short; 2],
}

/// `a * b`, divided by 2^320 and rounded, which has to be below 2^128.
fn share(a: &Short, b: &Short) -> Short {
    let mut wide = [0u64; 8];
    let mut i = 0;
    while i < 4 {
        let mut carry = 0u64;
        let mut j = 0;
        while j < 4 {
            (wide[i + j], carry) = a[j].carrying_mul_add(b[i], wide[i + j], carry);
            j += 1;
        }
        wide[i + 4] = carry;
        i += 1;
    }
    let rounded = (wide[6] as u128) << 64 | wide[5] as u128;
    let rounded = rounded.wrapping_add((wide[4] >> 63) as u128);
    [rounded as u64, (rounded >> 64) as u64, 0, 0]
}

impl Split {
    /// The numbers `a` and `b`. Either they or their negatives have at most 128 bits.
    pub fn apply<const IS_FULL: bool>(
        &self,
        scalars: &AnyField<4, IS_FULL>,
        scalar: &Short,
    ) -> [Short; 2] {
        let value = scalars.value(scalar);
        let mut second = SHORT_ZERO;
        for (part, factor) in self.shares.iter().zip(&self.seconds) {
            let part = scalars.reduced(&share(&value, part));
            second = scalars.add(&second, &scalars.mul(&part, &scalars.reduced(factor)));
        }
        let lambda = scalars.reduced(&self.lambda);
        [scalars.sub(scalar, &scalars.mul(&second, &lambda)), second]
    }
}
