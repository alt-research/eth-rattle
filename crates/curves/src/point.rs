// Points of short Weierstrass curves, y^2 = x^3 + a x + b, over any field.

use crate::field::{Arithmetic, Short};

/// A point in affine coordinates, or `None` at infinity.
pub type Affine<E> = Option<(E, E)>;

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
        let xx = f.square(&p.x);
        let yy = f.square(&p.y);
        let yyyy = f.square(&yy);
        let s = f.mul(&p.x, &yy);
        let mut m = f.add(&f.add(&xx, &xx), &xx);
        if self.a != f.zero() {
            let zz = f.square(&p.z);
            m = f.add(&m, &f.mul(&self.a, &f.square(&zz)));
        }
        // The slope and z are half of what they usually are, which takes fewer additions.
        let m = f.half(&m);
        let x = f.sub(&f.square(&m), &f.add(&s, &s));
        let y = f.sub(&f.mul(&m, &f.sub(&s, &x)), &yyyy);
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
        let y = f.sub(&f.mul(&r, &f.sub(&v, &x)), &f.mul(&s1, &hhh));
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
        let y = f.sub(&f.mul(&r, &f.sub(&v, &x)), &f.mul(&p.y, &hhh));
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

    /// `p * a + q * b`, for numbers of 256 bits.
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
