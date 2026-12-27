// The field below secp256k1, whose modulus is 2^256 - 0x1000003d1. That makes it
// much faster than a field of any modulus, and Ethereum needs it for nearly every
// transaction.

use crate::field::{Arithmetic, raw_add, raw_half, raw_sub};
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
fn sub_small(a: &Element, b: u64) -> (Element, bool) {
    let mut out = ZERO;
    let mut is_under;
    (out[0], is_under) = a[0].borrowing_sub(b, false);
    (out[1], is_under) = a[1].borrowing_sub(0, is_under);
    (out[2], is_under) = a[2].borrowing_sub(0, is_under);
    (out[3], is_under) = a[3].borrowing_sub(0, is_under);
    (out, is_under)
}

/// Takes the modulus away from a number below twice the modulus, if it isn't below
/// the modulus. `is_over` says that 2^256 is missing from it.
fn reduce(a: &Element, is_over: bool) -> Element {
    let (less, is_large) = add_small(a, EXCESS);
    if is_over || is_large { less } else { *a }
}

/// A number of 512 bits modulo the modulus. 2^256 is as much as the excess.
#[inline(always)]
fn reduce_wide(wide: &[u64; 8]) -> Element {
    let mut out = ZERO;
    let mut carry = 0u64;
    let mut i = 0;
    while i < 4 {
        (out[i], carry) = wide[i + 4].carrying_mul_add(EXCESS, wide[i], carry);
        i += 1;
    }
    let (low, high) = carry.carrying_mul(EXCESS, 0);
    let mut is_over;
    (out[0], is_over) = out[0].carrying_add(low, false);
    (out[1], is_over) = out[1].carrying_add(high, is_over);
    (out[2], is_over) = out[2].carrying_add(0, is_over);
    (out[3], is_over) = out[3].carrying_add(0, is_over);
    reduce(&out, is_over)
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

    fn add(&self, a: &Element, b: &Element) -> Element {
        let (sum, is_over) = raw_add(a, b);
        reduce(&sum, is_over)
    }

    fn sub(&self, a: &Element, b: &Element) -> Element {
        let (rest, is_under) = raw_sub(a, b);
        // To add the modulus is to take away what it lacks to 2^256.
        if is_under {
            sub_small(&rest, EXCESS).0
        } else {
            rest
        }
    }

    #[inline(always)]
    fn mul(&self, a: &Element, b: &Element) -> Element {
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
        reduce_wide(&wide)
    }

    #[inline(always)]
    fn square(&self, a: &Element) -> Element {
        // The products of two different limbs come twice.
        let mut wide = [0u64; 8];
        let mut i = 0;
        while i < 3 {
            let mut carry = 0u64;
            let mut j = i + 1;
            while j < 4 {
                (wide[i + j], carry) = a[j].carrying_mul_add(a[i], wide[i + j], carry);
                j += 1;
            }
            wide[i + 4] = carry;
            i += 1;
        }
        // All shifts come before the sum, so that nothing disturbs its carries.
        let mut twice = [0u64; 8];
        let mut squares = [0u64; 8];
        twice[0] = wide[0] << 1;
        i = 1;
        while i < 8 {
            twice[i] = wide[i] << 1 | wide[i - 1] >> 63;
            i += 1;
        }
        i = 0;
        while i < 4 {
            (squares[2 * i], squares[2 * i + 1]) = a[i].carrying_mul(a[i], 0);
            i += 1;
        }
        reduce_wide(&raw_add(&twice, &squares).0)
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
    use crate::field::Field;

    /// The same as the field that takes any modulus.
    #[test]
    fn agrees_with_the_general_field() {
        let field = Field::new(MODULUS);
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
            }
        }
        assert_eq!(Base.read(&[0xff; 32]), None);
    }
}
