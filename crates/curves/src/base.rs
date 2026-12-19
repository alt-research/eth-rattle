// The field below secp256k1, whose modulus is 2^256 - 0x1000003d1. That makes it
// much faster than a field of any modulus, and Ethereum needs it for nearly every
// transaction.

use crate::field::Arithmetic;
use crate::inverse::inverse;

/// Four limbs, least significant first, below the modulus.
pub type Element = [u64; 4];

/// What the modulus lacks to 2^256.
const EXCESS: u64 = 0x1_0000_03d1;

pub const MODULUS: Element = [EXCESS.wrapping_neg(), u64::MAX, u64::MAX, u64::MAX];
/// Minus the inverse of the modulus, modulo 2^64.
const MINUS_INVERSE: u64 = 0xd838091dd2253531;

const ZERO: Element = [0; 4];
const ONE: Element = [1, 0, 0, 0];

/// The field itself. Its elements are the plain numbers.
pub struct Base;

/// The sum modulo 2^256, and whether it was more than that.
fn add_small(a: &Element, b: u64) -> (Element, bool) {
    let mut out = ZERO;
    let mut carry = b;
    let mut i = 0;
    while i < 4 {
        let (sum, is_over) = a[i].overflowing_add(carry);
        out[i] = sum;
        carry = is_over as u64;
        i += 1;
    }
    (out, carry != 0)
}

/// Takes the modulus away from a number below twice the modulus, if it isn't below
/// the modulus. `is_over` says that 2^256 is missing from it.
fn reduce(a: &Element, is_over: bool) -> Element {
    let (less, is_large) = add_small(a, EXCESS);
    if is_over || is_large { less } else { *a }
}

/// A number of 512 bits modulo the modulus. 2^256 is as much as the excess.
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
        let mut out = ZERO;
        let mut carry = false;
        let mut i = 0;
        while i < 4 {
            let (sum, first) = a[i].overflowing_add(b[i]);
            let (sum, second) = sum.overflowing_add(carry as u64);
            out[i] = sum;
            carry = first | second;
            i += 1;
        }
        reduce(&out, carry)
    }

    fn sub(&self, a: &Element, b: &Element) -> Element {
        let mut out = ZERO;
        let mut borrow = false;
        let mut i = 0;
        while i < 4 {
            let (rest, first) = a[i].overflowing_sub(b[i]);
            let (rest, second) = rest.overflowing_sub(borrow as u64);
            out[i] = rest;
            borrow = first | second;
            i += 1;
        }
        if !borrow {
            return out;
        }
        // To add the modulus is to take away what it lacks to 2^256.
        let mut take = EXCESS;
        i = 0;
        while i < 4 {
            let (rest, is_under) = out[i].overflowing_sub(take);
            out[i] = rest;
            take = is_under as u64;
            i += 1;
        }
        out
    }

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
        let mut above = 0u64;
        let mut carry = false;
        i = 0;
        while i < 4 {
            let (low, high) = (wide[2 * i], wide[2 * i + 1]);
            let (square_low, square_high) = a[i].carrying_mul(a[i], 0);
            (wide[2 * i], carry) = (low << 1 | above).carrying_add(square_low, carry);
            (wide[2 * i + 1], carry) = (high << 1 | low >> 63).carrying_add(square_high, carry);
            above = high >> 63;
            i += 1;
        }
        reduce_wide(&wide)
    }

    fn neg(&self, a: &Element) -> Element {
        self.sub(&ZERO, a)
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
