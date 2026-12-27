// The field below secp256k1, whose modulus is 2^256 - 0x1000003d1. That makes it
// much faster than a field of any modulus, and Ethereum needs it for nearly every
// transaction.

use crate::field::{
    Arithmetic, Wide, line, raw_add, raw_half, raw_sub, raw_sub_with, wide_product, wide_square,
};
use crate::inverse::inverse;

/// Four limbs, least significant first, below the modulus.
pub type Element = [u64; 4];

/// What the modulus lacks to 2^256.
const EXCESS: u64 = 0x1_0000_03d1;

pub const MODULUS: Element = [u64::MAX - EXCESS + 1, u64::MAX, u64::MAX, u64::MAX];
/// Minus the inverse of the modulus, modulo 2^64.
const MINUS_INVERSE: u64 = 0xd838091dd2253531;

const ZERO: Element = [0; 4];
const ONE: Element = [1, 0, 0, 0];

/// The field itself. Its elements are the plain numbers.
pub struct Base;

/// The sum modulo 2^256, and whether it was more than that.
#[inline(always)]
fn add_small(a: &Element, b: u64) -> (Element, bool) {
    let mut out = ZERO;
    let mut is_over;
    (out[0], is_over) = a[0].carrying_add(b, false);
    (out[1], is_over) = a[1].carrying_add(0, is_over);
    (out[2], is_over) = a[2].carrying_add(0, is_over);
    (out[3], is_over) = a[3].carrying_add(0, is_over);
    (out, is_over)
}

/// The difference modulo 2^256, and whether it was below zero.
#[inline(always)]
fn sub_small(a: &Element, b: u64) -> (Element, bool) {
    let mut out = ZERO;
    let mut is_under;
    (out[0], is_under) = a[0].borrowing_sub(b, false);
    (out[1], is_under) = a[1].borrowing_sub(0, is_under);
    (out[2], is_under) = a[2].borrowing_sub(0, is_under);
    (out[3], is_under) = a[3].borrowing_sub(0, is_under);
    (out, is_under)
}

/// `EXCESS` if `is_there` is set, and zero otherwise. Whether it is can't be predicted, so this
/// shouldn't be a jump.
#[inline(always)]
fn excess_if(is_there: bool) -> u64 {
    EXCESS & 0u64.wrapping_sub(is_there as u64)
}

/// Adds the excess, which is to take the modulus away modulo 2^256, if `is_over` is set.
/// The sum has to be below 2^256.
///
/// A carry out of the lowest limb is rare, as the excess is so small. A jump that is nearly never
/// taken costs less than to add zeros to the other limbs.
#[inline(always)]
fn add_excess(a: &Element, is_over: bool) -> Element {
    let (lowest, carry) = a[0].overflowing_add(excess_if(is_over));
    if carry {
        return add_small(a, EXCESS).0;
    }
    [lowest, a[1], a[2], a[3]]
}

/// Takes the excess away, which is to add the modulus modulo 2^256, if `is_under` is set.
/// The difference may not be below zero.
#[inline(always)]
fn sub_excess(a: &Element, is_under: bool) -> Element {
    let (lowest, borrow) = a[0].overflowing_sub(excess_if(is_under));
    if borrow {
        return sub_small(a, EXCESS).0;
    }
    [lowest, a[1], a[2], a[3]]
}

/// Takes the modulus away from a number below 2^256, if it isn't below the modulus. Those that
/// aren't are rare, and all have the same highest limb.
#[inline(always)]
fn reduce(a: &Element) -> Element {
    if a[3] == u64::MAX {
        let (less, is_large) = add_small(a, EXCESS);
        if is_large {
            return less;
        }
    }
    *a
}

/// A number of 512 bits modulo the modulus. 2^256 is as much as the excess.
#[inline(always)]
fn reduce_wide(wide: &Wide<4>) -> Element {
    let (product, above) = line(&wide.high, EXCESS);
    let (sum, carry) = raw_add(&wide.low, &product);
    // At most the excess, as the line is below 2^256 times that.
    let (low, high) = above.wrapping_add(carry as u64).carrying_mul(EXCESS, 0);
    let (first, carry) = sum[0].overflowing_add(low);
    let (second, carry) = sum[1].carrying_add(high, carry);
    if carry {
        // Even rarer than above. If this goes on to the end, what is left is below 2^67.
        let (third, carry) = sum[2].overflowing_add(1);
        let (fourth, is_over) = sum[3].overflowing_add(carry as u64);
        return reduce(&add_excess(&[first, second, third, fourth], is_over));
    }
    reduce(&[first, second, sum[2], sum[3]])
}

impl Base {
    /// Reads a big-endian number, if it is below the modulus.
    pub fn read(&self, bytes: &[u8; 32]) -> Option<Element> {
        let mut out = ZERO;
        let mut i = 0;
        while i < 32 {
            out[3 - i / 8] = out[3 - i / 8] << 8 | bytes[i] as u64;
            i += 1;
        }
        if add_small(&out, EXCESS).1 {
            None
        } else {
            Some(out)
        }
    }

    pub fn write(&self, a: &Element) -> [u8; 32] {
        let mut out = [0u8; 32];
        let mut i = 0;
        while i < 32 {
            out[i] = (a[3 - i / 8] >> (56 - 8 * (i % 8))) as u8;
            i += 1;
        }
        out
    }

    /// `a` to the power of 2^`count`, times `b`.
    fn raise(&self, a: &Element, count: u32, b: &Element) -> Element {
        let mut out = *a;
        let mut i = 0;
        while i < count {
            out = self.square(&out);
            i += 1;
        }
        self.mul(&out, b)
    }

    /// The powers of `a` whose exponents have 2, 22 and 223 bits, all of them ones.
    /// The exponent for roots starts with these.
    fn powers(&self, a: &Element) -> (Element, Element, Element) {
        let two = self.raise(a, 1, a);
        let three = self.raise(&two, 1, a);
        let six = self.raise(&three, 3, &three);
        let nine = self.raise(&six, 3, &three);
        let eleven = self.raise(&nine, 2, &two);
        let some = self.raise(&eleven, 11, &eleven);
        let half = self.raise(&some, 22, &some);
        let most = self.raise(&half, 44, &half);
        let more = self.raise(&most, 88, &most);
        let all = self.raise(&more, 44, &half);
        (two, some, self.raise(&all, 3, &three))
    }
}

impl Arithmetic for Base {
    type Element = Element;

    fn zero(&self) -> Element {
        ZERO
    }

    fn one(&self) -> Element {
        ONE
    }

    #[inline(always)]
    fn add(&self, a: &Element, b: &Element) -> Element {
        let (sum, is_over) = raw_add(a, b);
        reduce(&add_excess(&sum, is_over))
    }

    #[inline(always)]
    fn sub(&self, a: &Element, b: &Element) -> Element {
        let (rest, is_under) = raw_sub(a, b);
        sub_excess(&rest, is_under)
    }

    #[inline(always)]
    fn mul(&self, a: &Element, b: &Element) -> Element {
        reduce_wide(&wide_product(a, b))
    }

    #[inline(always)]
    fn square(&self, a: &Element) -> Element {
        reduce_wide(&wide_square(a))
    }

    #[inline(always)]
    fn mul_and_sub(&self, a: &Element, b: &Element, c: &Element, d: &Element) -> Element {
        let (first, second) = (wide_product(a, b), wide_product(c, d));
        let (low, borrow) = raw_sub(&first.low, &second.low);
        let (high, borrow) = raw_sub_with(&first.high, &second.high, borrow);
        // The modulus times 2^256 is more than each product.
        let high = sub_excess(&high, borrow);
        reduce_wide(&Wide { low, high })
    }

    fn neg(&self, a: &Element) -> Element {
        self.sub(&ZERO, a)
    }

    fn half(&self, a: &Element) -> Element {
        // The modulus is odd, so either the number or its sum with the modulus is even. To add
        // the modulus is to add 2^256, and to take away what it lacks to that.
        let is_odd = a[0] & 1 == 1;
        let (even, is_under) = sub_small(a, if is_odd { EXCESS } else { 0 });
        raw_half(&even, is_odd && !is_under)
    }

    fn invert(&self, a: &Element) -> Element {
        inverse(a, &MODULUS, MINUS_INVERSE, &ONE)
    }

    fn sqrt(&self, a: &Element) -> Option<Element> {
        let (two, some, most) = self.powers(a);
        let out = self.raise(&most, 23, &some);
        let out = self.raise(&out, 6, &two);
        let out = self.mul(&out, &out);
        let root = self.mul(&out, &out);
        if self.mul(&root, &root) == *a {
            Some(root)
        } else {
            None
        }
    }

    fn is_odd(&self, a: &Element) -> bool {
        a[0] & 1 == 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::field::FullField;

    /// The same as the field that takes any modulus.
    #[test]
    fn agrees_with_the_general_field() {
        let field = FullField::new(MODULUS);
        let wide = |a: &Element| field.reduced(a);
        let same = |a: &Element, b: &Element| {
            let b = field.value(b);
            assert_eq!(a[..], b[..4]);
        };
        let top = u64::MAX;
        let mut numbers = vec![
            ZERO,
            ONE,
            [EXCESS, 0, 0, 0],
            [0, 0, 0, 1 << 63],
            [top - EXCESS, top, top, top],
            [top - EXCESS - 1, top, top, top],
            [top, top, top, top - 1],
        ];
        let mut seed = 1u64;
        while numbers.len() < 60 {
            let mut number = ZERO;
            for limb in number.iter_mut() {
                seed = seed.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(11);
                *limb = seed ^ seed >> 31;
            }
            numbers.push(number);
        }
        for a in &numbers {
            let wide_a = wide(a);
            same(&Base.neg(a), &field.neg(&wide_a));
            same(&Base.half(a), &field.half(&wide_a));
            assert_eq!(Base.add(&Base.half(a), &Base.half(a)), *a);
            same(&Base.square(a), &field.mul(&wide_a, &wide_a));
            same(&Base.invert(a), &field.pow(&wide_a, &field.exponent(-2, 0)));
            assert_eq!(MINUS_INVERSE, field.factor);
            match (Base.sqrt(a), field.sqrt(&wide_a)) {
                (Some(a), Some(b)) => same(&a, &b),
                (None, None) => {}
                _ => panic!("only one has a root of {a:?}"),
            }
            assert_eq!(Base.read(&Base.write(a)), Some(*a));
            for b in &numbers {
                let wide_b = wide(b);
                same(&Base.add(a, b), &field.add(&wide_a, &wide_b));
                same(&Base.sub(a, b), &field.sub(&wide_a, &wide_b));
                same(&Base.mul(a, b), &field.mul(&wide_a, &wide_b));
                same(
                    &Base.mul_and_sub(a, b, b, b),
                    &field.sub(&field.mul(&wide_a, &wide_b), &field.square(&wide_b)),
                );
            }
        }
        assert_eq!(Base.read(&[0xff; 32]), None);
    }

    /// Numbers whose limbs make the rare carries happen, which random ones never do.
    #[test]
    fn rare_carries_are_right() {
        let field = FullField::new(MODULUS);
        let mut seed = 5u64;
        let mut next = || {
            seed = seed.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(11);
            seed ^ seed >> 31
        };
        let mut limb = || {
            let near = next() % 3;
            match next() % 8 {
                0 => near,
                1 => EXCESS.wrapping_add(near).wrapping_sub(1),
                2 => EXCESS.wrapping_neg().wrapping_add(near).wrapping_sub(1),
                3 => next(),
                // The lower halves of small multiples of the excess, and what those lack.
                4 => EXCESS.wrapping_mul(next() >> 28),
                5 => EXCESS.wrapping_mul(next() >> 28).wrapping_neg(),
                _ => u64::MAX - near,
            }
        };
        let mut number = || [limb(), limb(), limb(), limb()];
        // How often each kind of rare case came.
        let mut counts = [0; 5];
        for round in 0..200_000 {
            let (mut low, high) = (number(), number());
            let (product, above) = line(&high, EXCESS);
            if round % 2 == 0 {
                // Then the sum below has such limbs, and not the number.
                low = raw_sub(&low, &product).0;
            }
            let (sum, carry) = raw_add(&low, &product);
            let most = (above + carry as u64) as u128 * EXCESS as u128;
            let half = sum[1] as u128 * (1 << 64) + sum[0] as u128;
            let is_carried = half.checked_add(most).is_none();
            counts[0] += is_carried as usize;
            counts[1] += (is_carried && sum[2] & sum[3] == u64::MAX) as usize;
            // 2^256 is as much as the excess.
            let right = field.add(
                &field.reduced(&low),
                &field.mul(&field.reduced(&high), &field.small(EXCESS)),
            );
            assert_eq!(reduce_wide(&Wide { low, high }), field.value(&right));

            // Elements are below the modulus.
            let (Some(a), Some(b)) = (field.element(&low), field.element(&high)) else {
                counts[2] += 1;
                continue;
            };
            let (sum, is_over) = raw_add(&low, &high);
            counts[3] += (is_over && sum[0] >= EXCESS.wrapping_neg()) as usize;
            let (rest, is_under) = raw_sub(&low, &high);
            counts[4] += (is_under && rest[0] < EXCESS) as usize;
            assert_eq!(Base.add(&low, &high), field.value(&field.add(&a, &b)));
            assert_eq!(Base.sub(&low, &high), field.value(&field.sub(&a, &b)));
            let right = field.sub(&field.square(&a), &field.square(&b));
            assert_eq!(
                Base.mul_and_sub(&low, &low, &high, &high),
                field.value(&right)
            );
        }
        assert!(counts.iter().all(|count| *count > 30), "{counts:?}");
    }
}
