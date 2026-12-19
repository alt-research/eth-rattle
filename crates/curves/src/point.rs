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

/// Some bits of a number from bit `at` on. There are fewer than 64.
fn bits(number: &Short, at: usize, count: usize) -> usize {
    let (limb, shift) = (at / 64, at % 64);
    let mut value = number[limb] >> shift;
    if shift > 0 && limb < 3 {
        value |= number[limb + 1] << (64 - shift);
    }
    value as usize & ((1 << count) - 1)
}

impl<'a, F: Arithmetic> Curve<'a, F> {
    pub fn contains(&self, x: &F::Element, y: &F::Element) -> bool {
        let f = self.field;
        f.mul(y, y) == self.right_side(x)
    }

    /// `x^3 + a x + b`.
    pub fn right_side(&self, x: &F::Element) -> F::Element {
        let f = self.field;
        let square_plus_a = f.add(&f.mul(x, x), &self.a);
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
        let square = f.mul(&inverse, &inverse);
        let cube = f.mul(&square, &inverse);
        Some((f.mul(&p.x, &square), f.mul(&p.y, &cube)))
    }

    pub fn double(&self, p: &Jacobian<F::Element>) -> Jacobian<F::Element> {
        let f = self.field;
        if self.is_infinity(p) {
            return *p;
        }
        let xx = f.mul(&p.x, &p.x);
        let yy = f.mul(&p.y, &p.y);
        let yyyy = f.mul(&yy, &yy);
        let zz = f.mul(&p.z, &p.z);
        let xyy = f.mul(&p.x, &yy);
        let s = f.add(&xyy, &xyy);
        let s = f.add(&s, &s);
        let mut m = f.add(&f.add(&xx, &xx), &xx);
        if self.a != f.zero() {
            m = f.add(&m, &f.mul(&self.a, &f.mul(&zz, &zz)));
        }
        let x = f.sub(&f.mul(&m, &m), &f.add(&s, &s));
        let y2 = f.add(&yyyy, &yyyy);
        let y4 = f.add(&y2, &y2);
        let y8 = f.add(&y4, &y4);
        let y = f.sub(&f.mul(&m, &f.sub(&s, &x)), &y8);
        let yz = f.mul(&p.y, &p.z);
        Jacobian {
            x,
            y,
            z: f.add(&yz, &yz),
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
        let z1z1 = f.mul(&p.z, &p.z);
        let z2z2 = f.mul(&q.z, &q.z);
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
        let hh = f.mul(&h, &h);
        let hhh = f.mul(&h, &hh);
        let v = f.mul(&u1, &hh);
        let x = f.sub(&f.sub(&f.mul(&r, &r), &hhh), &f.add(&v, &v));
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
    fn add_affine(
        &self,
        p: &Jacobian<F::Element>,
        q: &(F::Element, F::Element),
    ) -> Jacobian<F::Element> {
        let f = self.field;
        if self.is_infinity(p) {
            return Jacobian {
                x: q.0,
                y: q.1,
                z: f.one(),
            };
        }
        let zz = f.mul(&p.z, &p.z);
        let h = f.sub(&f.mul(&q.0, &zz), &p.x);
        let r = f.sub(&f.mul(&q.1, &f.mul(&p.z, &zz)), &p.y);
        if h == f.zero() {
            if r == f.zero() {
                return self.double(p);
            }
            return self.infinity();
        }
        let hh = f.mul(&h, &h);
        let hhh = f.mul(&h, &hh);
        let v = f.mul(&p.x, &hh);
        let x = f.sub(&f.sub(&f.mul(&r, &r), &hhh), &f.add(&v, &v));
        let y = f.sub(&f.mul(&r, &f.sub(&v, &x)), &f.mul(&p.y, &hhh));
        Jacobian {
            x,
            y,
            z: f.mul(&h, &p.z),
        }
    }

    /// The sum of products of points and numbers of 256 bits, by Pippenger's
    /// method. From the top, it takes a few bits of all numbers at a time, and
    /// first adds up the points that have the same bits there.
    pub fn sum_of_products(&self, terms: &[(Affine<F::Element>, Short)]) -> Jacobian<F::Element> {
        let mut width = 2;
        while width < 12 && terms.len() >> (width + 3) > 0 {
            width += 1;
        }
        let mut sum = self.infinity();
        let mut at = 256usize.next_multiple_of(width);
        while at > 0 {
            at -= width;
            let mut i = 0;
            while i < width {
                sum = self.double(&sum);
                i += 1;
            }
            let mut same = vec![self.infinity(); 1 << width];
            for (point, number) in terms {
                let digit = bits(number, at, width);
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
