// Points of short Weierstrass curves, y^2 = x^3 + a x + b, over any field.

use crate::field::{AnyField, Arithmetic, Short};

/// A point in affine coordinates, or `None` at infinity.
pub type Affine<E> = Option<(E, E)>;

/// Points that aren't infinity, as x and y.
pub(crate) type Points<E> = Vec<(E, E)>;

/// A point in Jacobian coordinates: x / z^2 and y / z^3. It is at infinity if
/// z is zero.
#[derive(Clone, Copy)]
pub struct Jacobian<E> {
    pub x: E,
    pub y: E,
    pub z: E,
}

pub struct Curve<'a, F: Arithmetic> {
    pub field: &'a F,
    /// To add points, this has to be zero or minus three.
    pub a: F::Element,
    pub b: F::Element,
}

/// How many terms share a table in `sum_by_tables`.
const GROUP: usize = 5;

/// The width for `sum_by_digits` with the fewest additions, and about how many
/// those are.
fn best_width(terms: usize, bits: usize) -> (usize, usize) {
    let (mut width, mut least) = (1, usize::MAX);
    let mut candidate = 1;
    while candidate <= 12 {
        let cost = bits.div_ceil(candidate) * (terms + (2 << candidate));
        if cost < least {
            (width, least) = (candidate, cost);
        }
        candidate += 1;
    }
    (width, least)
}

/// Some bits of a number from bit `at` on. There are fewer than 64. Bits from 256
/// on are zeros.
pub(crate) fn digit_of(number: &Short, at: usize, count: usize) -> usize {
    let (limb, shift) = (at / 64, at % 64);
    if limb > 3 {
        return 0;
    }
    let mut value = number[limb] >> shift;
    if shift > 0 && limb < 3 {
        value |= number[limb + 1] << (64 - shift);
    }
    value as usize & ((1 << count) - 1)
}

/// The digits of a number with zeros between them. All others are odd, and in absolute value
/// below 2^(width - 1). The first is the least significant, and one for 2^i is at i.
pub(crate) struct Digits {
    pub digits: [i16; 256],
    pub count: usize,
}

pub(crate) fn digits(value: &Short, is_negative: bool, width: usize) -> Digits {
    let mut out = Digits {
        digits: [0; 256],
        count: 0,
    };
    let mut bits = 256;
    while bits > 0 && value[bits / 64 - 1] == 0 {
        bits -= 64;
    }
    // After a digit below zero, the rest of the number is one more.
    let mut more = 0;
    let mut at = 0;
    // The number is at most half of the order, so nothing is left after 256 bits.
    while at < 256 && (at < bits || more == 1) {
        if (value[at / 64] >> (at % 64)) & 1 == more {
            at += 1;
            continue;
        }
        let mut digit = digit_of(value, at, width) as i16 + more as i16;
        more = 0;
        if digit > 1 << (width - 1) {
            digit -= 1 << width;
            more = 1;
        }
        out.digits[at] = if is_negative { -digit } else { digit };
        out.count = at + 1;
        at += width;
    }
    out
}

/// The same for a number modulo the order of a group. The negative of a large one is shorter.
pub(crate) fn digits_modulo<const IS_FULL: bool>(
    scalars: &AnyField<4, IS_FULL>,
    scalar: &Short,
    width: usize,
) -> Digits {
    let is_negative = scalars.is_large(scalar);
    let shorter = if is_negative {
        scalars.neg(scalar)
    } else {
        *scalar
    };
    digits(&scalars.value(&shorter), is_negative, width)
}

impl<'a, F: Arithmetic> Curve<'a, F> {
    pub fn contains(&self, x: &F::Element, y: &F::Element) -> bool {
        let f = self.field;
        f.square(y) == self.right_side(x)
    }

    /// `x^3 + a x + b`.
    pub fn right_side(&self, x: &F::Element) -> F::Element {
        let f = self.field;
        let square_plus_a = f.add(&f.square(x), &self.a);
        f.add(&f.mul(&square_plus_a, x), &self.b)
    }

    pub fn infinity(&self) -> Jacobian<F::Element> {
        Jacobian {
            x: self.field.one(),
            y: self.field.one(),
            z: self.field.zero(),
        }
    }

    pub fn is_infinity(&self, p: &Jacobian<F::Element>) -> bool {
        p.z == self.field.zero()
    }

    pub fn jacobian(&self, p: &Affine<F::Element>) -> Jacobian<F::Element> {
        match p {
            Some((x, y)) => Jacobian {
                x: *x,
                y: *y,
                z: self.field.one(),
            },
            None => self.infinity(),
        }
    }

    pub fn affine(&self, p: &Jacobian<F::Element>) -> Affine<F::Element> {
        if self.is_infinity(p) {
            return None;
        }
        let f = self.field;
        let inverse = f.invert(&p.z);
        let square = f.square(&inverse);
        let cube = f.mul(&square, &inverse);
        Some((f.mul(&p.x, &square), f.mul(&p.y, &cube)))
    }

    pub fn double(&self, p: &Jacobian<F::Element>) -> Jacobian<F::Element> {
        let f = self.field;
        if self.is_infinity(p) {
            return *p;
        }
        // A third of 3 x^2 + a z^4, which for minus three is 3 (x - z^2) (x + z^2).
        let third = if self.a == f.zero() {
            f.square(&p.x)
        } else {
            let zz = f.square(&p.z);
            f.mul(&f.sub(&p.x, &zz), &f.add(&p.x, &zz))
        };
        let yy = f.square(&p.y);
        let s = f.mul(&p.x, &yy);
        // The slope and z are half of what they usually are, which takes fewer additions.
        let m = f.half(&f.add(&f.add(&third, &third), &third));
        let x = f.sub(&f.square(&m), &f.add(&s, &s));
        let y = f.mul_and_sub(&m, &f.sub(&s, &x), &yy, &yy);
        Jacobian {
            x,
            y,
            z: f.mul(&p.y, &p.z),
        }
    }

    pub fn add(&self, p: &Jacobian<F::Element>, q: &Jacobian<F::Element>) -> Jacobian<F::Element> {
        if self.is_infinity(p) {
            return *q;
        }
        if self.is_infinity(q) {
            return *p;
        }
        let f = self.field;
        let z1z1 = f.square(&p.z);
        let z2z2 = f.square(&q.z);
        let u1 = f.mul(&p.x, &z2z2);
        let u2 = f.mul(&q.x, &z1z1);
        let s1 = f.mul(&p.y, &f.mul(&q.z, &z2z2));
        let s2 = f.mul(&q.y, &f.mul(&p.z, &z1z1));
        if u1 == u2 {
            if s1 == s2 {
                return self.double(p);
            }
            return self.infinity();
        }
        let h = f.sub(&u2, &u1);
        let r = f.sub(&s2, &s1);
        let hh = f.square(&h);
        let hhh = f.mul(&h, &hh);
        let v = f.mul(&u1, &hh);
        let x = f.sub(&f.sub(&f.square(&r), &hhh), &f.add(&v, &v));
        let y = f.mul_and_sub(&r, &f.sub(&v, &x), &s1, &hhh);
        Jacobian {
            x,
            y,
            z: f.mul(&h, &f.mul(&p.z, &q.z)),
        }
    }

    /// `p` times a little-endian number.
    pub fn mul(&self, p: &Jacobian<F::Element>, scalar: &[u64]) -> Jacobian<F::Element> {
        let mut result = self.infinity();
        let mut i = 64 * scalar.len();
        while i > 0 {
            i -= 1;
            result = self.double(&result);
            if (scalar[i / 64] >> (i % 64)) & 1 == 1 {
                result = self.add(&result, p);
            }
        }
        result
    }

    /// Adds a point in affine coordinates, which takes less work.
    pub fn add_affine(
        &self,
        p: &Jacobian<F::Element>,
        q: &(F::Element, F::Element),
    ) -> Jacobian<F::Element> {
        if self.is_infinity(p) {
            return Jacobian {
                x: q.0,
                y: q.1,
                z: self.field.one(),
            };
        }
        self.add_with(p, q, &p.z)
    }

    /// The same for a `p` whose z lacks a factor. The z of the sum lacks it too. This is only
    /// for curves whose `a` is zero.
    pub fn add_affine_without(
        &self,
        p: &Jacobian<F::Element>,
        q: &(F::Element, F::Element),
        factor: &F::Element,
    ) -> Jacobian<F::Element> {
        let f = self.field;
        if self.is_infinity(p) {
            let square = f.square(factor);
            return Jacobian {
                x: f.mul(&q.0, &square),
                y: f.mul(&q.1, &f.mul(&square, factor)),
                z: f.one(),
            };
        }
        self.add_with(p, q, &f.mul(&p.z, factor))
    }

    /// Adds `q` to a `p` that isn't at infinity and whose whole z is `z`.
    fn add_with(
        &self,
        p: &Jacobian<F::Element>,
        q: &(F::Element, F::Element),
        z: &F::Element,
    ) -> Jacobian<F::Element> {
        let f = self.field;
        let zz = f.square(z);
        let h = f.sub(&f.mul(&q.0, &zz), &p.x);
        let r = f.sub(&f.mul(&q.1, &f.mul(z, &zz)), &p.y);
        if h == f.zero() {
            if r == f.zero() {
                return self.double(p);
            }
            return self.infinity();
        }
        let hh = f.square(&h);
        let hhh = f.mul(&h, &hh);
        let v = f.mul(&p.x, &hh);
        let x = f.sub(&f.sub(&f.square(&r), &hhh), &f.add(&v, &v));
        let y = f.mul_and_sub(&r, &f.sub(&v, &x), &p.y, &hhh);
        Jacobian {
            x,
            y,
            z: f.mul(&h, &p.z),
        }
    }

    /// The sum of products of points and numbers of 256 bits.
    pub fn sum_of_products(&self, terms: &[(Affine<F::Element>, Short)]) -> Jacobian<F::Element> {
        self.sum_of_short_products(terms, 256)
    }

    /// The sum of products of points and numbers below 2^`bits`, where `bits` is at
    /// most 256.
    pub fn sum_of_short_products(
        &self,
        terms: &[(Affine<F::Element>, Short)],
        bits: usize,
    ) -> Jacobian<F::Element> {
        // Roughly how many additions each way takes.
        let groups = terms.len().div_ceil(GROUP);
        let by_tables = groups * ((1 << GROUP) + bits);
        let (width, by_digits) = best_width(terms.len(), bits);
        if by_tables <= by_digits {
            self.sum_by_tables(terms, bits)
        } else {
            self.sum_by_digits(terms, bits, width)
        }
    }

    /// For each group of a few terms, a table of the sums of all subsets of
    /// their points. Then one bit of all numbers at a time picks one sum of each
    /// table.
    pub(crate) fn sum_by_tables(
        &self,
        terms: &[(Affine<F::Element>, Short)],
        bits: usize,
    ) -> Jacobian<F::Element> {
        let mut tables = Vec::with_capacity(terms.len().div_ceil(GROUP));
        for group in terms.chunks(GROUP) {
            let mut table = vec![self.infinity(); 1 << group.len()];
            let mut subset = 1;
            while subset < table.len() {
                // The subset without its first point, and that point.
                let rest = &table[subset & (subset - 1)];
                table[subset] = match &group[subset.trailing_zeros() as usize].0 {
                    Some(point) => self.add_affine(rest, point),
                    None => *rest,
                };
                subset += 1;
            }
            tables.push(table);
        }
        let mut sum = self.infinity();
        let mut at = bits;
        while at > 0 {
            at -= 1;
            sum = self.double(&sum);
            for (table, group) in tables.iter().zip(terms.chunks(GROUP)) {
                let mut subset = 0;
                for (i, (_, number)) in group.iter().enumerate() {
                    subset |= digit_of(number, at, 1) << i;
                }
                if subset > 0 {
                    sum = self.add(&sum, &table[subset]);
                }
            }
        }
        sum
    }

    /// Pippenger's method. From the top, it takes a few bits of all numbers at a
    /// time, and first adds up the points that have the same bits there.
    pub(crate) fn sum_by_digits(
        &self,
        terms: &[(Affine<F::Element>, Short)],
        bits: usize,
        width: usize,
    ) -> Jacobian<F::Element> {
        let mut sum = self.infinity();
        let mut at = bits.next_multiple_of(width);
        while at > 0 {
            at -= width;
            let mut i = 0;
            while i < width {
                sum = self.double(&sum);
                i += 1;
            }
            let mut same = vec![self.infinity(); 1 << width];
            for (point, number) in terms {
                let digit = digit_of(number, at, width);
                if let (Some(point), true) = (point, digit > 0) {
                    same[digit] = self.add_affine(&same[digit], point);
                }
            }
            // The points of the largest digit are in all of these sums, and so
            // count as often as they have to.
            let mut above = self.infinity();
            let mut digit = same.len() - 1;
            while digit > 0 {
                above = self.add(&above, &same[digit]);
                sum = self.add(&sum, &above);
                digit -= 1;
            }
        }
        sum
    }

    /// The first odd multiples of a point, as x and y for a z that they share.
    ///
    /// Where `a` isn't zero, these are on another curve, unless z is divided out. The order of
    /// the point has to be above twice `count`.
    pub(crate) fn odd_multiples_over(
        &self,
        point: &(F::Element, F::Element),
        count: usize,
    ) -> (Points<F::Element>, F::Element) {
        let f = self.field;
        let twice = self.double(&self.jacobian(&Some(*point)));
        let step = (twice.x, twice.y);
        // If the z of all points lacks that of the double, the double is easier to add.
        let square = f.square(&twice.z);
        let mut multiple = Jacobian {
            x: f.mul(&point.0, &square),
            y: f.mul(&point.1, &f.mul(&square, &twice.z)),
            z: f.one(),
        };
        let mut multiples = Vec::with_capacity(count);
        let mut before = Vec::with_capacity(count);
        let mut product = f.one();
        while multiples.len() < count {
            if !multiples.is_empty() {
                multiple = self.add_affine(&multiple, &step);
            }
            multiples.push(multiple);
            before.push(product);
            product = f.mul(&product, &multiple.z);
        }
        // They share the product of all z. Each one lacks what comes before it and after it.
        let mut out = vec![*point; count];
        let mut after = f.one();
        let mut at = count;
        while at > 0 {
            at -= 1;
            let multiple = &multiples[at];
            let factor = f.mul(&before[at], &after);
            let square = f.square(&factor);
            let x = f.mul(&multiple.x, &square);
            out[at] = (x, f.mul(&multiple.y, &f.mul(&square, &factor)));
            after = f.mul(&after, &multiple.z);
        }
        (out, f.mul(&product, &twice.z))
    }

    /// The same in affine coordinates.
    pub(crate) fn odd_multiples(
        &self,
        point: &(F::Element, F::Element),
        count: usize,
    ) -> Points<F::Element> {
        let f = self.field;
        let (mut multiples, z) = self.odd_multiples_over(point, count);
        let inverse = f.invert(&z);
        let square = f.square(&inverse);
        let cube = f.mul(&square, &inverse);
        for (x, y) in multiples.iter_mut() {
            *x = f.mul(x, &square);
            *y = f.mul(y, &cube);
        }
        multiples
    }

    /// The sum of two products of points and numbers, each from the number's digits and the
    /// point's first odd multiples.
    pub(crate) fn add_two(
        &self,
        numbers: [(&Digits, &Points<F::Element>); 2],
    ) -> Jacobian<F::Element> {
        let mut at = std::cmp::max(numbers[0].0.count, numbers[1].0.count);
        let mut result = self.infinity();
        while at > 0 {
            at -= 1;
            result = self.double(&result);
            for (number, multiples) in numbers {
                let digit = number.digits[at];
                if digit == 0 {
                    continue;
                }
                let (x, mut y) = multiples[(digit.unsigned_abs() / 2) as usize];
                if digit < 0 {
                    y = self.field.neg(&y);
                }
                result = self.add_affine(&result, &(x, y));
            }
        }
        result
    }

    /// `p * a + q * b`, for numbers of 256 bits, bit by bit.
    #[cfg(test)]
    pub fn mul_two(
        &self,
        p: &Jacobian<F::Element>,
        a: &[u64],
        q: &Jacobian<F::Element>,
        b: &[u64],
    ) -> Jacobian<F::Element> {
        let both = self.add(p, q);
        let mut result = self.infinity();
        let mut i = 256;
        while i > 0 {
            i -= 1;
            result = self.double(&result);
            let use_p = (a[i / 64] >> (i % 64)) & 1 == 1;
            let use_q = (b[i / 64] >> (i % 64)) & 1 == 1;
            if use_p && use_q {
                result = self.add(&result, &both);
            } else if use_p {
                result = self.add(&result, p);
            } else if use_q {
                result = self.add(&result, q);
            }
        }
        result
    }
}
