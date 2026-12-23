// Prime fields in Montgomery form, and their quadratic extensions.
//
// The number of limbs is fixed when the code is compiled, so that the compiler can
// unroll the loops. There are only two: six for BLS12-381, and four for the rest.

use crate::inverse::inverse;

/// An element of the field below BLS12-381, or a number of that size: six limbs,
/// least significant first.
pub type Fe = [u64; 6];
/// The same for fields of 256 bits or a little less.
pub type Short = [u64; 4];

/// `c0 + c1 * u`, where `u * u` is minus one.
pub type Pair<const N: usize> = [[u64; N]; 2];
pub type Fe2 = Pair<6>;

pub const FE_ZERO: Fe = [0; 6];
pub const SHORT_ZERO: Short = [0; 4];

/// What point arithmetic needs of a field.
pub trait Arithmetic {
    type Element: Copy + PartialEq;

    fn zero(&self) -> Self::Element;
    fn one(&self) -> Self::Element;
    fn add(&self, a: &Self::Element, b: &Self::Element) -> Self::Element;
    fn sub(&self, a: &Self::Element, b: &Self::Element) -> Self::Element;
    fn mul(&self, a: &Self::Element, b: &Self::Element) -> Self::Element;
    fn square(&self, a: &Self::Element) -> Self::Element;
    fn neg(&self, a: &Self::Element) -> Self::Element;
    /// Half of an element, so that twice that is the element.
    fn half(&self, a: &Self::Element) -> Self::Element;
    /// The inverse, or zero for zero.
    fn invert(&self, a: &Self::Element) -> Self::Element;
    /// Either square root, if there is one. The modulus has to be 3 modulo 4.
    fn sqrt(&self, a: &Self::Element) -> Option<Self::Element>;
    /// The sign of RFC 9380: the parity of the first coordinate that isn't
    /// zero.
    fn is_odd(&self, a: &Self::Element) -> bool;

    /// `a` to the power of a little-endian number. It takes up to four bits at a
    /// time, of which the last is a one, so that it needs only odd powers.
    fn pow(&self, a: &Self::Element, exponent: &[u64]) -> Self::Element {
        let is_set = |i: usize| (exponent[i / 64] >> (i % 64)) & 1 == 1;
        let square = self.square(a);
        let mut powers = [*a; 8];
        let mut i = 1;
        while i < 8 {
            powers[i] = self.mul(&powers[i - 1], &square);
            i += 1;
        }
        let mut result = self.one();
        let mut above = 64 * exponent.len();
        while above > 0 && !is_set(above - 1) {
            above -= 1;
        }
        while above > 0 {
            if !is_set(above - 1) {
                result = self.square(&result);
                above -= 1;
                continue;
            }
            let mut at = above.saturating_sub(4);
            while !is_set(at) {
                at += 1;
            }
            let mut digit = 0;
            while above > at {
                above -= 1;
                digit = 2 * digit + is_set(above) as usize;
                result = self.square(&result);
            }
            result = self.mul(&result, &powers[digit / 2]);
        }
        result
    }
}

/// A field of an odd prime with at most `64 * N` bits. Its elements are below the
/// modulus.
#[derive(Clone, Copy)]
pub struct Field<const N: usize> {
    pub modulus: [u64; N],
    /// Minus the inverse of the modulus, modulo 2^64.
    pub factor: u64,
    /// One, in Montgomery form.
    pub one: [u64; N],
    /// The square of the Montgomery radix, which converts into that form.
    pub radix_squared: [u64; N],
}

pub fn is_at_least<const N: usize>(a: &[u64; N], b: &[u64; N]) -> bool {
    let mut i = N;
    while i > 0 {
        i -= 1;
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

pub fn raw_add<const N: usize>(a: &[u64; N], b: &[u64; N]) -> ([u64; N], bool) {
    raw_add_with(a, b, false)
}

/// The sum, and one more if `carry` is set.
fn raw_add_with<const N: usize>(a: &[u64; N], b: &[u64; N], carry: bool) -> ([u64; N], bool) {
    let mut out = [0; N];
    let mut carry = carry;
    let mut i = 0;
    while i < N {
        (out[i], carry) = a[i].carrying_add(b[i], carry);
        i += 1;
    }
    (out, carry)
}

pub fn raw_sub<const N: usize>(a: &[u64; N], b: &[u64; N]) -> ([u64; N], bool) {
    raw_sub_with(a, b, false)
}

/// The difference, and one less if `borrow` is set.
fn raw_sub_with<const N: usize>(a: &[u64; N], b: &[u64; N], borrow: bool) -> ([u64; N], bool) {
    let mut out = [0; N];
    let mut borrow = borrow;
    let mut i = 0;
    while i < N {
        (out[i], borrow) = a[i].borrowing_sub(b[i], borrow);
        i += 1;
    }
    (out, borrow)
}

/// A product that isn't reduced yet, or a sum of such, in two halves. It is below the modulus
/// times 2^(64 N). To add these up and to reduce only the sum is much less work than to reduce
/// each product.
#[derive(Clone, Copy)]
pub struct Wide<const N: usize> {
    low: [u64; N],
    high: [u64; N],
}

/// `a` times a number, plus `b` and `carry`, and the limb above that.
fn raw_times_and_add<const N: usize>(
    a: &[u64; N],
    times: u64,
    b: &[u64; N],
    carry: u64,
) -> ([u64; N], u64) {
    let mut out = [0; N];
    let mut carry = carry;
    let mut i = 0;
    while i < N {
        (out[i], carry) = a[i].carrying_mul_add(times, b[i], carry);
        i += 1;
    }
    (out, carry)
}

/// Half of a number, whose bit above all limbs is `is_over`.
pub fn raw_half<const N: usize>(a: &[u64; N], is_over: bool) -> [u64; N] {
    let mut out = [0; N];
    let mut above = is_over as u64;
    let mut i = N;
    while i > 0 {
        i -= 1;
        out[i] = a[i] >> 1 | above << 63;
        above = a[i] & 1;
    }
    out
}

impl<const N: usize> Field<N> {
    /// Takes the modulus away from a number below twice the modulus, if it isn't
    /// below the modulus. `is_over` says that 2^(64 N) is missing from it.
    fn reduce(&self, a: &[u64; N], is_over: bool) -> [u64; N] {
        let (less, borrow) = raw_sub(a, &self.modulus);
        let is_below = borrow && !is_over;
        let mut out = [0; N];
        let mut i = 0;
        while i < N {
            // Which one it is can't be predicted, so this shouldn't be a jump.
            out[i] = if is_below { a[i] } else { less[i] };
            i += 1;
        }
        out
    }

    /// Converts a number into Montgomery form, if it is below the modulus.
    pub fn element(&self, value: &[u64; N]) -> Option<[u64; N]> {
        if is_at_least(value, &self.modulus) {
            None
        } else {
            Some(self.mul(value, &self.radix_squared))
        }
    }

    /// Converts any number of `N` limbs into Montgomery form.
    pub fn reduced(&self, value: &[u64; N]) -> [u64; N] {
        self.mul(value, &self.radix_squared)
    }

    pub fn small(&self, value: u64) -> [u64; N] {
        self.reduced(&from_u64(value))
    }

    /// The number that an element stands for.
    pub fn value(&self, a: &[u64; N]) -> [u64; N] {
        self.mul(a, &from_u64(1))
    }

    /// Reads a big-endian number, if it is below the modulus.
    pub fn read(&self, bytes: &[u8]) -> Option<[u64; N]> {
        self.element(&from_be_bytes(bytes))
    }

    /// Writes an element as a big-endian number that fills `out`.
    pub fn write(&self, a: &[u64; N], out: &mut [u8]) {
        let value = self.value(a);
        let count = out.len();
        let mut i = 0;
        while i < count {
            out[count - 1 - i] = if i < 8 * N {
                (value[i / 8] >> (8 * (i % 8))) as u8
            } else {
                0
            };
            i += 1;
        }
    }

    /// `(modulus + add) / 2^shift`, for exponents.
    pub fn exponent(&self, add: i64, shift: u32) -> [u64; N] {
        let small = from_u64(add.unsigned_abs());
        // No modulus here is within four of 2^(64 N).
        let mut value = if add < 0 {
            raw_sub(&self.modulus, &small).0
        } else {
            raw_add(&self.modulus, &small).0
        };
        let mut step = 0;
        while step < shift {
            let mut i = 0;
            while i < N {
                let above = if i < N - 1 { value[i + 1] << 63 } else { 0 };
                value[i] = value[i] >> 1 | above;
                i += 1;
            }
            step += 1;
        }
        value
    }

    /// `a * b` without the reduction. The factors may be above the modulus, if the product is
    /// below what a `Wide` can be.
    pub fn mul_wide(&self, a: &[u64; N], b: &[u64; N]) -> Wide<N> {
        let mut low = [0; N];
        let mut high = [0; N];
        let mut i = 0;
        while i < N {
            let mut carry;
            (low[i], carry) = a[0].carrying_mul_add(b[i], high[0], 0);
            let mut j = 1;
            while j < N {
                (high[j - 1], carry) = a[j].carrying_mul_add(b[i], high[j], carry);
                j += 1;
            }
            high[N - 1] = carry;
            i += 1;
        }
        Wide { low, high }
    }

    /// The element that `mul` gives for the same product.
    pub fn shrink(&self, a: &Wide<N>) -> [u64; N] {
        // For each limb of the lower half, this adds the multiple of the modulus that makes the
        // lowest limb zero, and drops that limb. What is left is at most the modulus.
        let p = &self.modulus;
        let mut rest = a.low;
        let mut i = 0;
        while i < N {
            let scale = rest[0].wrapping_mul(self.factor);
            let (_, mut carry) = scale.carrying_mul_add(p[0], rest[0], 0);
            let mut j = 1;
            while j < N {
                (rest[j - 1], carry) = scale.carrying_mul_add(p[j], rest[j], carry);
                j += 1;
            }
            rest[N - 1] = carry;
            i += 1;
        }
        let (sum, is_over) = raw_add(&rest, &a.high);
        self.reduce(&sum, is_over)
    }

    /// The sum of the products of each of `a` and its one of `b`, with a single reduction. There
    /// may be eight products at most, and all factors may be as large as the modulus.
    ///
    /// This is `mul` with more to add in each step. By Longa, "Efficient Algorithms for Large
    /// Prime Characteristic Fields and Their Application to Bilinear Pairings".
    pub fn sum_of_products<const T: usize>(
        &self,
        a: &[&[u64; N]; T],
        b: &[&[u64; N]; T],
    ) -> [u64; N] {
        let p = &self.modulus;
        let mut sum = [0u64; N];
        let mut above = 0u64;
        let mut i = 0;
        while i < N {
            let mut over = 0u64;
            let mut t = 0;
            while t < T {
                let mut carry = 0;
                let mut j = 0;
                while j < N {
                    (sum[j], carry) = a[t][j].carrying_mul_add(b[t][i], sum[j], carry);
                    j += 1;
                }
                let is_over;
                (above, is_over) = above.carrying_add(carry, false);
                over = over.wrapping_add(is_over as u64);
                t += 1;
            }
            let scale = sum[0].wrapping_mul(self.factor);
            let (_, mut carry) = scale.carrying_mul_add(p[0], sum[0], 0);
            let mut j = 1;
            while j < N {
                (sum[j - 1], carry) = scale.carrying_mul_add(p[j], sum[j], carry);
                j += 1;
            }
            let is_over;
            (sum[N - 1], is_over) = above.carrying_add(carry, false);
            above = over.wrapping_add(is_over as u64);
            i += 1;
        }
        self.reduce_small(&sum, above)
    }

    /// `a` times a number below 15, plus `b`. Each may be as large as the modulus.
    pub fn times_and_add(&self, a: &[u64; N], times: u64, b: &[u64; N]) -> [u64; N] {
        let (sum, above) = raw_times_and_add(a, times, b, 0);
        self.reduce_small(&sum, above)
    }

    /// The same before the reduction.
    pub fn times_and_add_wide(&self, a: &Wide<N>, times: u64, b: &Wide<N>) -> Wide<N> {
        let (low, carry) = raw_times_and_add(&a.low, times, &b.low, 0);
        let (high, above) = raw_times_and_add(&a.high, times, &b.high, carry);
        Wide {
            low,
            high: self.reduce_small(&high, above),
        }
    }

    /// Takes the modulus away from a number as often as it fits. The number has another limb
    /// `above`, and is at most 16 times the modulus.
    fn reduce_small(&self, a: &[u64; N], above: u64) -> [u64; N] {
        // With only the highest bits of both, where those of the modulus are rounded up, this is
        // never too often. It is at most once too few, for a modulus whose first byte is above
        // 24, as each one here has.
        let top = above << 8 | a[N - 1] >> 56;
        let often = top.wrapping_mul(self.top_inverse()) >> 16;
        let mut out = [0; N];
        let (mut carry, mut borrow) = (0, false);
        let mut i = 0;
        while i < N {
            let limb;
            (limb, carry) = self.modulus[i].carrying_mul_add(often, carry, 0);
            (out[i], borrow) = a[i].borrowing_sub(limb, borrow);
            i += 1;
        }
        self.reduce(&out, false)
    }

    /// 2^16 divided by one more than the first byte of the modulus.
    fn top_inverse(&self) -> u64 {
        (1 << 16) / ((self.modulus[N - 1] >> 56) + 1)
    }

    /// The modulus minus an element. For zero, that is the modulus.
    pub fn minus(&self, a: &[u64; N]) -> [u64; N] {
        raw_sub(&self.modulus, a).0
    }

    pub fn minus_wide(&self, a: &Wide<N>) -> Wide<N> {
        let (low, borrow) = raw_sub(&[0; N], &a.low);
        Wide {
            low,
            high: raw_sub_with(&self.modulus, &a.high, borrow).0,
        }
    }

    pub fn add_wide(&self, a: &Wide<N>, b: &Wide<N>) -> Wide<N> {
        let (low, carry) = raw_add(&a.low, &b.low);
        let (high, is_over) = raw_add_with(&a.high, &b.high, carry);
        // To take the modulus away from the upper half changes nothing after the reduction.
        Wide {
            low,
            high: self.reduce(&high, is_over),
        }
    }

    pub fn sub_wide(&self, a: &Wide<N>, b: &Wide<N>) -> Wide<N> {
        let (low, borrow) = raw_sub(&a.low, &b.low);
        let (high, borrow) = raw_sub_with(&a.high, &b.high, borrow);
        Wide {
            low,
            high: self.lift(&high, borrow),
        }
    }

    /// Adds the modulus to what a subtraction has left, if that was below zero.
    fn lift(&self, a: &[u64; N], is_under: bool) -> [u64; N] {
        let mut missing = [0; N];
        let mut i = 0;
        while i < N {
            missing[i] = if is_under { self.modulus[i] } else { 0 };
            i += 1;
        }
        raw_add(a, &missing).0
    }

    /// Whether the number is more than half of the modulus.
    pub fn is_large(&self, a: &[u64; N]) -> bool {
        let half = self.exponent(1, 1);
        is_at_least(&self.value(a), &half)
    }
}

impl<const N: usize> Arithmetic for Field<N> {
    type Element = [u64; N];

    fn zero(&self) -> [u64; N] {
        [0; N]
    }

    fn one(&self) -> [u64; N] {
        self.one
    }

    fn add(&self, a: &[u64; N], b: &[u64; N]) -> [u64; N] {
        let (sum, is_over) = raw_add(a, b);
        self.reduce(&sum, is_over)
    }

    fn sub(&self, a: &[u64; N], b: &[u64; N]) -> [u64; N] {
        let (difference, borrow) = raw_sub(a, b);
        self.lift(&difference, borrow)
    }

    /// Montgomery multiplication. For each limb of `b`, it adds the product with `a`
    /// and the multiple of the modulus that makes the lowest limb zero, and drops
    /// that limb.
    ///
    /// If `b` is below the modulus p and `a` below R = 2^(64 N), the sum ends below
    /// (a b + R p) / R, and so below 2 p.
    fn mul(&self, a: &[u64; N], b: &[u64; N]) -> [u64; N] {
        let p = &self.modulus;
        let mut sum = [0u64; N];
        let mut is_over = false;
        let mut i = 0;
        while i < N {
            let (low, mut carry) = a[0].carrying_mul_add(b[i], sum[0], 0);
            let scale = low.wrapping_mul(self.factor);
            let (_, mut other_carry) = scale.carrying_mul_add(p[0], low, 0);
            let mut j = 1;
            while j < N {
                let limb;
                (limb, carry) = a[j].carrying_mul_add(b[i], sum[j], carry);
                (sum[j - 1], other_carry) = scale.carrying_mul_add(p[j], limb, other_carry);
                j += 1;
            }
            // Before each step the sum is below a + p, so one more bit holds it.
            (sum[N - 1], is_over) = carry.carrying_add(other_carry, is_over);
            i += 1;
        }
        self.reduce(&sum, is_over)
    }

    fn square(&self, a: &[u64; N]) -> [u64; N] {
        self.mul(a, a)
    }

    fn neg(&self, a: &[u64; N]) -> [u64; N] {
        self.sub(&[0; N], a)
    }

    fn half(&self, a: &[u64; N]) -> [u64; N] {
        // The modulus is odd, so either the number or its sum with the modulus is even.
        let is_odd = a[0] & 1 == 1;
        let mut missing = [0; N];
        let mut i = 0;
        while i < N {
            missing[i] = if is_odd { self.modulus[i] } else { 0 };
            i += 1;
        }
        let (even, is_over) = raw_add(a, &missing);
        raw_half(&even, is_over)
    }

    fn invert(&self, a: &[u64; N]) -> [u64; N] {
        // The inverse of a R, times R^2, is the inverse of a in Montgomery form.
        inverse(a, &self.modulus, self.factor, &self.radix_squared)
    }

    fn sqrt(&self, a: &[u64; N]) -> Option<[u64; N]> {
        let root = self.pow(a, &self.exponent(1, 2));
        if self.square(&root) == *a {
            Some(root)
        } else {
            None
        }
    }

    fn is_odd(&self, a: &[u64; N]) -> bool {
        self.value(a)[0] & 1 == 1
    }
}

fn from_u64<const N: usize>(value: u64) -> [u64; N] {
    let mut out = [0; N];
    out[0] = value;
    out
}

/// Reads a big-endian number of at most `8 * N` bytes. Any before those are
/// ignored.
pub fn from_be_bytes<const N: usize>(bytes: &[u8]) -> [u64; N] {
    let mut out = [0; N];
    let mut i = 0;
    while i < 8 * N && i < bytes.len() {
        out[i / 8] |= (bytes[bytes.len() - 1 - i] as u64) << (8 * (i % 8));
        i += 1;
    }
    out
}

/// The extension of a field whose modulus is 3 modulo 4 by a root of minus
/// one. Four times the modulus is below 2^(64 N).
#[derive(Clone, Copy)]
pub struct Extension<const N: usize> {
    pub base: Field<N>,
}

impl<const N: usize> Extension<N> {
    pub fn conjugate(&self, a: &Pair<N>) -> Pair<N> {
        [a[0], self.base.neg(&a[1])]
    }

    pub fn scale(&self, a: &Pair<N>, by: &[u64; N]) -> Pair<N> {
        [self.base.mul(&a[0], by), self.base.mul(&a[1], by)]
    }

    pub fn small(&self, c0: u64, c1: u64) -> Pair<N> {
        [self.base.small(c0), self.base.small(c1)]
    }

    /// `a * b` without the reductions.
    pub fn mul_wide(&self, a: &Pair<N>, b: &Pair<N>) -> [Wide<N>; 2] {
        let f = &self.base;
        let low = f.mul_wide(&a[0], &b[0]);
        let high = f.mul_wide(&a[1], &b[1]);
        // Neither sum is reduced, so their product is below four times the modulus squared.
        let cross = f.mul_wide(&raw_add(&a[0], &a[1]).0, &raw_add(&b[0], &b[1]).0);
        [
            f.sub_wide(&low, &high),
            f.sub_wide(&f.sub_wide(&cross, &low), &high),
        ]
    }

    /// The square of `a` without the reductions.
    pub fn square_wide(&self, a: &Pair<N>) -> [Wide<N>; 2] {
        // (a0 + a1) (a0 - a1) is a0^2 - a1^2.
        let f = &self.base;
        [
            f.mul_wide(&raw_add(&a[0], &a[1]).0, &f.sub(&a[0], &a[1])),
            f.mul_wide(&raw_add(&a[0], &a[0]).0, &a[1]),
        ]
    }

    pub fn shrink(&self, a: &[Wide<N>; 2]) -> Pair<N> {
        [self.base.shrink(&a[0]), self.base.shrink(&a[1])]
    }

    pub fn add_wide(&self, a: &[Wide<N>; 2], b: &[Wide<N>; 2]) -> [Wide<N>; 2] {
        let f = &self.base;
        [f.add_wide(&a[0], &b[0]), f.add_wide(&a[1], &b[1])]
    }

    pub fn sub_wide(&self, a: &[Wide<N>; 2], b: &[Wide<N>; 2]) -> [Wide<N>; 2] {
        let f = &self.base;
        [f.sub_wide(&a[0], &b[0]), f.sub_wide(&a[1], &b[1])]
    }
}

impl<const N: usize> Arithmetic for Extension<N> {
    type Element = Pair<N>;

    fn zero(&self) -> Pair<N> {
        [[0; N], [0; N]]
    }

    fn one(&self) -> Pair<N> {
        [self.base.one, [0; N]]
    }

    fn add(&self, a: &Pair<N>, b: &Pair<N>) -> Pair<N> {
        [self.base.add(&a[0], &b[0]), self.base.add(&a[1], &b[1])]
    }

    fn sub(&self, a: &Pair<N>, b: &Pair<N>) -> Pair<N> {
        [self.base.sub(&a[0], &b[0]), self.base.sub(&a[1], &b[1])]
    }

    fn mul(&self, a: &Pair<N>, b: &Pair<N>) -> Pair<N> {
        self.shrink(&self.mul_wide(a, b))
    }

    fn square(&self, a: &Pair<N>) -> Pair<N> {
        self.shrink(&self.square_wide(a))
    }

    fn invert(&self, a: &Pair<N>) -> Pair<N> {
        let f = &self.base;
        let norm = f.add(&f.square(&a[0]), &f.square(&a[1]));
        let inverse = f.invert(&norm);
        [f.mul(&a[0], &inverse), f.neg(&f.mul(&a[1], &inverse))]
    }

    fn neg(&self, a: &Pair<N>) -> Pair<N> {
        [self.base.neg(&a[0]), self.base.neg(&a[1])]
    }

    fn half(&self, a: &Pair<N>) -> Pair<N> {
        [self.base.half(&a[0]), self.base.half(&a[1])]
    }

    // A square root, by algorithm 9 of Adj and Rodriguez-Henriquez, "Square
    // root computation over even extension fields".
    fn sqrt(&self, a: &Pair<N>) -> Option<Pair<N>> {
        let base = &self.base;
        let power = self.pow(a, &base.exponent(-3, 2));
        let start = self.mul(&power, a);
        let alpha = self.mul(&power, &start);
        let minus_one = [base.neg(&base.one), [0; N]];
        let root = if alpha == minus_one {
            [base.neg(&start[1]), start[0]]
        } else {
            let shifted = self.add(&self.one(), &alpha);
            self.mul(&self.pow(&shifted, &base.exponent(-1, 1)), &start)
        };
        if self.square(&root) == *a {
            Some(root)
        } else {
            None
        }
    }

    fn is_odd(&self, a: &Pair<N>) -> bool {
        if a[0] == [0; N] {
            self.base.is_odd(&a[1])
        } else {
            self.base.is_odd(&a[0])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{base, bls12381, bn254, secp256k1, secp256r1};

    impl<const N: usize> Field<N> {
        /// Works out the constants of a field.
        pub fn new(modulus: [u64; N]) -> Field<N> {
            // Newton's iteration doubles the number of correct bits each time.
            let mut inverse = 1u64;
            for _ in 0..6 {
                let error = modulus[0].wrapping_mul(inverse);
                inverse = inverse.wrapping_mul(2u64.wrapping_sub(error));
            }
            let mut field = Field {
                modulus,
                factor: inverse.wrapping_neg(),
                one: [0; N],
                radix_squared: [0; N],
            };
            // Double one until it is the radix, and then its square.
            let mut power = from_u64(1);
            for i in 0..128 * N {
                if i == 64 * N {
                    field.one = power;
                }
                power = field.add(&power, &power);
            }
            field.radix_squared = power;
            field
        }
    }

    /// Numbers to test with: those at the edges, and others.
    fn numbers<const N: usize>(modulus: &[u64; N], count: usize) -> Vec<[u64; N]> {
        let mut out = vec![[0; N], from_u64(1), from_u64(2), from_u64(u64::MAX)];
        for less in [1, 2, 3] {
            out.push(raw_sub(modulus, &from_u64(less)).0);
        }
        let mut half = *modulus;
        half[N - 1] >>= 1;
        out.push(half);
        for i in 0..N {
            let mut power = [0; N];
            power[i] = 1 << 40;
            out.push(power);
            out.push(raw_sub(modulus, &power).0);
        }
        let mut seed = 5u64;
        while out.len() < count {
            let mut number = [0; N];
            for limb in number.iter_mut() {
                seed = seed.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(11);
                *limb = seed ^ seed >> 31;
                // Some limbs are full or empty, where carries are most likely to go wrong.
                if seed >> 60 == 1 {
                    *limb = 0;
                } else if seed >> 60 == 2 {
                    *limb = u64::MAX;
                }
            }
            if !is_at_least(&number, modulus) {
                out.push(number);
            }
        }
        out
    }

    /// `a * b` modulo the modulus, by doubling and adding in plain numbers.
    fn slow_product<const N: usize>(a: &[u64; N], b: &[u64; N], modulus: &[u64; N]) -> [u64; N] {
        let twice_or_add = |a: &[u64; N], b: &[u64; N]| {
            let (sum, is_over) = raw_add(a, b);
            if is_over || is_at_least(&sum, modulus) {
                raw_sub(&sum, modulus).0
            } else {
                sum
            }
        };
        let mut out = [0; N];
        for i in (0..64 * N).rev() {
            out = twice_or_add(&out, &out);
            if (b[i / 64] >> (i % 64)) & 1 == 1 {
                out = twice_or_add(&out, a);
            }
        }
        out
    }

    fn check<const N: usize>(field: &Field<N>) {
        let right = Field::new(field.modulus);
        assert_eq!(field.factor, right.factor);
        assert_eq!(field.one, right.one);
        assert_eq!(field.radix_squared, right.radix_squared);

        let p = &field.modulus;
        let numbers = numbers(p, 120);
        for a in &numbers {
            let wide = field.element(a).unwrap();
            assert_eq!(field.value(&wide), *a);
            assert_eq!(field.value(&field.square(&wide)), slow_product(a, a, p));
            // Fermat's little theorem gives the inverse too.
            let inverse = field.invert(&wide);
            assert_eq!(inverse, field.pow(&wide, &field.exponent(-2, 0)));
            assert_eq!(field.mul(&inverse, &wide) == field.one, *a != [0; N]);
            assert_eq!(field.add(&wide, &field.neg(&wide)), [0; N]);
            let half = field.half(&wide);
            assert!(!is_at_least(&half, p));
            assert_eq!(field.add(&half, &half), wide);
            for b in &numbers {
                let other = field.element(b).unwrap();
                let product = field.mul(&wide, &other);
                let long = field.mul_wide(&wide, &other);
                assert_eq!(field.shrink(&long), product);
                let square = field.mul_wide(&other, &other);
                let sum = field.shrink(&field.add_wide(&long, &square));
                assert_eq!(sum, field.add(&product, &field.square(&other)));
                let rest = field.shrink(&field.sub_wide(&long, &square));
                assert_eq!(rest, field.sub(&product, &field.square(&other)));
                assert_eq!(field.value(&product), slow_product(a, b, p));
                let sum = field.add(&wide, &other);
                assert!(!is_at_least(&sum, p));
                assert_eq!(field.sub(&sum, &other), wide);
                assert_eq!(field.add(&field.sub(&wide, &other), &other), wide);
            }
        }
        // Any number may be reduced.
        let top = [u64::MAX; N];
        let mut rest = top;
        while is_at_least(&rest, p) {
            rest = raw_sub(&rest, p).0;
        }
        assert_eq!(field.value(&field.reduced(&top)), rest);
        assert_eq!(field.element(p), None);
        assert_eq!(field.element(&top), None);
    }

    #[test]
    fn fields_are_right() {
        check(&bls12381::FIELD);
        check(&bls12381::SCALARS);
        check(&bn254::FIELD);
        check(&bn254::SCALARS);
        check(&secp256k1::SCALARS);
        check(&secp256r1::FIELD);
        check(&secp256r1::SCALARS);
        check(&Field::new(base::MODULUS));
    }

    #[test]
    fn powers_are_right() {
        let field = &bls12381::FIELD;
        let a = field.small(7);
        let mut power = field.one;
        for i in 0..600u64 {
            assert_eq!(field.pow(&a, &[i]), power, "{i}");
            power = field.mul(&power, &a);
        }
        assert_eq!(field.pow(&a, &[]), field.one);
        assert_eq!(
            field.pow(&a, &[0, 1, 0]),
            field.pow(&field.pow(&a, &[1 << 32]), &[1 << 32])
        );
    }
}
