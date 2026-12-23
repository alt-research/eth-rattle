// The ate pairing on curves of embedding degree 12 whose twist has degree
// six, which covers BN254 and BLS12-381.
//
// An element of the top field is a polynomial in w of degree five over the
// quadratic extension, where w^6 is a fixed non-residue xi.

use crate::field::{Arithmetic, Extension, Pair, Short, Wide};
use crate::point::{Digits, digits};

pub type Fe12<const N: usize> = [Pair<N>; 6];

/// Which power of w maps the twist to the curve.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Twist {
    /// x w^2 and y w^3, where the twist's b is b / xi.
    Divided,
    /// x / w^2 and y / w^3, where the twist's b is b xi.
    Multiplied,
}

pub struct Tower<const N: usize> {
    pub ext: Extension<N>,
    pub twist: Twist,
    /// The real part of xi, where w^6 is xi. It is below 15, and the other part is one.
    xi_real: u64,
    /// Powers of xi^((p - 1) / 6), from the zeroth.
    pub gamma: [Pair<N>; 6],
}

/// A point of the twist, not at infinity.
pub type TwistPoint<const N: usize> = (Pair<N>, Pair<N>);

/// A point of the curve, not at infinity.
pub type Point<const N: usize> = ([u64; N], [u64; N]);

/// A point (x, y) of the curve as x / y and 1 / y. A line is divided by y, which
/// the final exponentiation removes, and so has a coefficient of one.
#[derive(Clone, Copy)]
pub struct Scaled<const N: usize> {
    x_by_y: [u64; N],
    one_by_y: [u64; N],
}

/// An element of the quadratic extension before its reduction.
type WidePair<const N: usize> = [Wide<N>; 2];

/// A line's coefficients of x and of one, where that of y is one.
struct Line<const N: usize> {
    linear: Pair<N>,
    constant: Pair<N>,
}

impl<const N: usize> Tower<N> {
    /// A tower with xi = `xi_real` + u. `gamma` has the powers of
    /// xi^((p - 1) / 6), from the zeroth.
    pub fn new(ext: Extension<N>, twist: Twist, xi_real: u64, gamma: [Pair<N>; 6]) -> Tower<N> {
        Tower {
            ext,
            twist,
            xi_real,
            gamma,
        }
    }

    /// Works out the powers for `new`.
    #[cfg(test)]
    pub fn powers(ext: &Extension<N>, xi_real: u64) -> [Pair<N>; 6] {
        let xi = ext.small(xi_real, 1);
        // (p - 1) / 6, by dividing (p - 1) / 2 by three from the top.
        let mut exponent = ext.base.exponent(-1, 1);
        let mut rest = 0u128;
        let mut i = N;
        while i > 0 {
            i -= 1;
            let current = rest << 64 | exponent[i] as u128;
            exponent[i] = (current / 3) as u64;
            rest = current % 3;
        }
        let step = ext.pow(&xi, &exponent);
        let mut gamma = [ext.one(); 6];
        i = 1;
        while i < 6 {
            gamma[i] = ext.mul(&gamma[i - 1], &step);
            i += 1;
        }
        gamma
    }

    pub fn one(&self) -> Fe12<N> {
        let mut out = [self.ext.zero(); 6];
        out[0] = self.ext.one();
        out
    }

    /// Multiplies by xi.
    fn times_xi(&self, a: &Pair<N>) -> Pair<N> {
        let f = &self.ext.base;
        if self.xi_real == 1 {
            return [f.sub(&a[0], &a[1]), f.add(&a[0], &a[1])];
        }
        [
            f.times_and_add(&a[0], self.xi_real, &f.minus(&a[1])),
            f.times_and_add(&a[1], self.xi_real, &a[0]),
        ]
    }

    /// The same before the reduction.
    fn times_xi_wide(&self, a: &WidePair<N>) -> WidePair<N> {
        let f = &self.ext.base;
        if self.xi_real == 1 {
            return [f.sub_wide(&a[0], &a[1]), f.add_wide(&a[0], &a[1])];
        }
        [
            f.times_and_add_wide(&a[0], self.xi_real, &f.minus_wide(&a[1])),
            f.times_and_add_wide(&a[1], self.xi_real, &a[0]),
        ]
    }

    /// The product of two polynomials of degree two, by Karatsuba's method.
    fn mul_three(&self, a: &[Pair<N>; 3], b: &[Pair<N>; 3]) -> [WidePair<N>; 5] {
        let e = &self.ext;
        let v0 = e.mul_wide(&a[0], &b[0]);
        let v1 = e.mul_wide(&a[1], &b[1]);
        let v2 = e.mul_wide(&a[2], &b[2]);
        let cross = |i: usize, j: usize| e.mul_wide(&e.add(&a[i], &a[j]), &e.add(&b[i], &b[j]));
        let less = |sum: &WidePair<N>, x: &WidePair<N>, y: &WidePair<N>| {
            e.sub_wide(&e.sub_wide(sum, x), y)
        };
        [
            v0,
            less(&cross(0, 1), &v0, &v1),
            e.add_wide(&less(&cross(0, 2), &v0, &v2), &v1),
            less(&cross(1, 2), &v1, &v2),
            v2,
        ]
    }

    /// The same modulo v^3 - xi.
    fn mul_folded(&self, a: &[Pair<N>; 3], b: &[Pair<N>; 3]) -> [WidePair<N>; 3] {
        let e = &self.ext;
        let wide = self.mul_three(a, b);
        [
            e.add_wide(&wide[0], &self.times_xi_wide(&wide[3])),
            e.add_wide(&wide[1], &self.times_xi_wide(&wide[4])),
            wide[2],
        ]
    }

    /// The product of a polynomial of degree two and `b` + `c` v, modulo v^3 - xi.
    fn mul_by_two(&self, a: &[Pair<N>; 3], b: &Pair<N>, c: &Pair<N>) -> [Pair<N>; 3] {
        let e = &self.ext;
        let first = e.mul_wide(&a[0], b);
        let second = e.mul_wide(&a[1], c);
        let cross = e.mul_wide(&e.add(&a[0], &a[1]), &e.add(b, c));
        let top = self.times_xi_wide(&e.mul_wide(&a[2], c));
        [
            e.shrink(&e.add_wide(&first, &top)),
            e.shrink(&e.sub_wide(&e.sub_wide(&cross, &first), &second)),
            e.shrink(&e.add_wide(&second, &e.mul_wide(&a[2], b))),
        ]
    }

    /// The coefficients of the even and of the odd powers of w, as polynomials in v, which is
    /// w^2.
    fn halves(a: &Fe12<N>) -> [[Pair<N>; 3]; 2] {
        [[a[0], a[2], a[4]], [a[1], a[3], a[5]]]
    }

    /// The opposite of `halves`.
    fn joined(even: &[Pair<N>; 3], odd: &[Pair<N>; 3]) -> Fe12<N> {
        [even[0], odd[0], even[1], odd[1], even[2], odd[2]]
    }

    /// A polynomial of degree two times v, modulo v^3 - xi.
    fn times_v(&self, a: &[Pair<N>; 3]) -> [Pair<N>; 3] {
        [self.times_xi(&a[2]), a[0], a[1]]
    }

    fn times_v_wide(&self, a: &[WidePair<N>; 3]) -> [WidePair<N>; 3] {
        [self.times_xi_wide(&a[2]), a[0], a[1]]
    }

    fn add_three(&self, a: &[Pair<N>; 3], b: &[Pair<N>; 3]) -> [Pair<N>; 3] {
        let e = &self.ext;
        [
            e.add(&a[0], &b[0]),
            e.add(&a[1], &b[1]),
            e.add(&a[2], &b[2]),
        ]
    }

    /// By Karatsuba's method on the halves, and again on their three
    /// coefficients, which takes 18 products.
    pub fn mul(&self, a: &Fe12<N>, b: &Fe12<N>) -> Fe12<N> {
        let e = &self.ext;
        let ([a0, a1], [b0, b1]) = (Self::halves(a), Self::halves(b));
        let low = self.mul_folded(&a0, &b0);
        let high = self.mul_folded(&a1, &b1);
        let both = self.mul_folded(&self.add_three(&a0, &a1), &self.add_three(&b0, &b1));
        let shifted = self.times_v_wide(&high);
        let mut even = [e.zero(); 3];
        let mut odd = [e.zero(); 3];
        let mut i = 0;
        while i < 3 {
            even[i] = e.shrink(&e.add_wide(&low[i], &shifted[i]));
            odd[i] = e.shrink(&e.sub_wide(&e.sub_wide(&both[i], &low[i]), &high[i]));
            i += 1;
        }
        Self::joined(&even, &odd)
    }

    /// With v for w^2, this is the square of e + o w for the polynomials e and o
    /// in v of the even and the odd coefficients: e^2 + v o^2 + 2 e o w. The
    /// first part is (e + o) (e + v o) - e o - v e o, so two products do.
    fn square(&self, a: &Fe12<N>) -> Fe12<N> {
        let e = &self.ext;
        let [a0, a1] = Self::halves(a);
        let product = self.mul_folded(&a0, &a1);
        let other = self.add_three(&a0, &self.times_v(&a1));
        let both = self.mul_folded(&self.add_three(&a0, &a1), &other);
        let shifted = self.times_v_wide(&product);
        let mut even = [e.zero(); 3];
        let mut odd = [e.zero(); 3];
        let mut i = 0;
        while i < 3 {
            even[i] = e.shrink(&e.sub_wide(&e.sub_wide(&both[i], &product[i]), &shifted[i]));
            odd[i] = e.shrink(&product[i]);
            odd[i] = e.add(&odd[i], &odd[i]);
            i += 1;
        }
        Self::joined(&even, &odd)
    }

    /// (a + b y)^2 where y^2 is xi.
    fn square_pair(&self, a: &Pair<N>, b: &Pair<N>) -> (Pair<N>, Pair<N>) {
        let e = &self.ext;
        let (aa, bb) = (e.square_wide(a), e.square_wide(b));
        let sum = e.square_wide(&e.add(a, b));
        (
            e.shrink(&e.add_wide(&aa, &self.times_xi_wide(&bb))),
            e.shrink(&e.sub_wide(&e.sub_wide(&sum, &aa), &bb)),
        )
    }

    /// The square of an element that conjugation inverts, as all are after
    /// `easy_power`. By Granger and Scott, "Faster squaring in the cyclotomic
    /// subgroup of sixth degree extensions".
    pub fn square_unitary(&self, a: &Fe12<N>) -> Fe12<N> {
        let e = &self.ext;
        let (t0, t1) = self.square_pair(&a[0], &a[3]);
        let (t2, t3) = self.square_pair(&a[1], &a[4]);
        let (t4, t5) = self.square_pair(&a[2], &a[5]);
        // 3 t - 2 z, and 3 t + 2 z.
        let less = |t: &Pair<N>, z: &Pair<N>| {
            let difference = e.sub(t, z);
            e.add(&e.add(&difference, &difference), t)
        };
        let more = |t: &Pair<N>, z: &Pair<N>| {
            let sum = e.add(t, z);
            e.add(&e.add(&sum, &sum), t)
        };
        [
            less(&t0, &a[0]),
            more(&self.times_xi(&t5), &a[1]),
            less(&t2, &a[2]),
            more(&t1, &a[3]),
            less(&t4, &a[4]),
            more(&t3, &a[5]),
        ]
    }

    /// A power of an element that conjugation inverts. With a width above two, some small
    /// powers come first, and then there are fewer products.
    pub fn pow_unitary(&self, a: &Fe12<N>, exponent: u64, width: usize) -> Fe12<N> {
        let digits = digits(&[exponent, 0, 0, 0], false, width);
        // The first, third, fifth power and so on.
        let mut powers = vec![*a];
        if width > 2 {
            let square = self.square_unitary(a);
            let mut last = *a;
            while powers.len() < 1 << (width - 2) {
                last = self.mul(&last, &square);
                powers.push(last);
            }
        }
        let mut result = self.one();
        let mut i = digits.count;
        while i > 0 {
            i -= 1;
            if i + 1 < digits.count {
                result = self.square_unitary(&result);
            }
            let digit = digits.digits[i];
            if digit == 0 {
                continue;
            }
            let power = &powers[digit.unsigned_abs() as usize / 2];
            let factor = if digit < 0 {
                self.conjugate(power)
            } else {
                *power
            };
            result = if i + 1 < digits.count {
                self.mul(&result, &factor)
            } else {
                factor
            };
        }
        result
    }

    /// Multiplies by a line.
    fn mul_line(&self, a: &Fe12<N>, line: &Line<N>) -> Fe12<N> {
        let [even, odd] = Self::halves(a);
        match self.twist {
            // One, and the coefficients of w and of w^3.
            Twist::Divided => {
                let first = self.mul_by_two(&odd, &line.linear, &line.constant);
                let second = self.mul_by_two(&even, &line.linear, &line.constant);
                Self::joined(
                    &self.add_three(&even, &self.times_v(&first)),
                    &self.add_three(&odd, &second),
                )
            }
            // The coefficients of one and of w^2, and w^3.
            Twist::Multiplied => {
                let first = self.mul_by_two(&even, &line.constant, &line.linear);
                let second = self.mul_by_two(&odd, &line.constant, &line.linear);
                Self::joined(
                    &self.add_three(&first, &self.times_v(&self.times_v(&odd))),
                    &self.add_three(&second, &self.times_v(&even)),
                )
            }
        }
    }

    /// The power p^6, which negates w.
    pub fn conjugate(&self, a: &Fe12<N>) -> Fe12<N> {
        let mut out = *a;
        let mut i = 1;
        while i < 6 {
            out[i] = self.ext.neg(&a[i]);
            i += 2;
        }
        out
    }

    /// The power p.
    pub fn frobenius(&self, a: &Fe12<N>) -> Fe12<N> {
        let e = &self.ext;
        let mut out = *a;
        let mut i = 0;
        while i < 6 {
            out[i] = e.mul(&e.conjugate(&a[i]), &self.gamma[i]);
            i += 1;
        }
        out
    }

    fn invert(&self, a: &Fe12<N>) -> Fe12<N> {
        let e = &self.ext;
        // The product has only even powers of w, so it is x + y v + z v^2
        // where v is w^2.
        let conjugate = self.conjugate(a);
        let norm = self.mul(a, &conjugate);
        let (x, y, z) = (&norm[0], &norm[2], &norm[4]);
        let t0 = e.sub(&e.mul(x, x), &self.times_xi(&e.mul(y, z)));
        let t1 = e.sub(&self.times_xi(&e.mul(z, z)), &e.mul(x, y));
        let t2 = e.sub(&e.mul(y, y), &e.mul(x, z));
        let cross = e.add(&e.mul(z, &t1), &e.mul(y, &t2));
        let scale = e.invert(&e.add(&e.mul(x, &t0), &self.times_xi(&cross)));
        let zero = e.zero();
        let inverse = [
            e.mul(&t0, &scale),
            zero,
            e.mul(&t1, &scale),
            zero,
            e.mul(&t2, &scale),
            zero,
        ];
        self.mul(&conjugate, &inverse)
    }

    /// `a` to the power of a little-endian number.
    #[cfg(test)]
    pub fn pow(&self, a: &Fe12<N>, exponent: &[u64]) -> Fe12<N> {
        let mut result = self.one();
        let mut i = 64 * exponent.len();
        while i > 0 {
            i -= 1;
            result = self.square(&result);
            if (exponent[i / 64] >> (i % 64)) & 1 == 1 {
                result = self.mul(&result, a);
            }
        }
        result
    }

    /// The power (p^6 - 1) (p^2 + 1). After it, conjugation inverts.
    pub fn easy_power(&self, a: &Fe12<N>) -> Fe12<N> {
        let first = self.mul(&self.conjugate(a), &self.invert(a));
        self.mul(&self.frobenius(&self.frobenius(&first)), &first)
    }

    /// A point of the curve, as the steps of Miller's loop take it. Its y isn't
    /// zero if its order is odd.
    pub fn scaled(&self, p: &Point<N>) -> Scaled<N> {
        let f = &self.ext.base;
        let one_by_y = f.invert(&p.1);
        Scaled {
            x_by_y: f.mul(&p.0, &one_by_y),
            one_by_y,
        }
    }

    /// The line through `t` of the given slope, as the slope and the constant slope x - y.
    fn line(&self, t: &TwistPoint<N>, slope: &Pair<N>) -> [Pair<N>; 2] {
        let e = &self.ext;
        [*slope, e.sub(&e.mul(slope, &t.0), &t.1)]
    }

    /// Multiplies `f` by a line at the curve's point `p`, up to a factor that the final
    /// exponentiation removes.
    fn mul_line_at(&self, f: &Fe12<N>, line: &[Pair<N>; 2], p: &Scaled<N>) -> Fe12<N> {
        let e = &self.ext;
        let line = Line {
            linear: e.neg(&e.scale(&line[0], &p.x_by_y)),
            constant: e.scale(&line[1], &p.one_by_y),
        };
        self.mul_line(f, &line)
    }

    /// The point whose line of that slope meets both `t` and `q`.
    fn third(&self, t: &TwistPoint<N>, q: &TwistPoint<N>, slope: &Pair<N>) -> TwistPoint<N> {
        let e = &self.ext;
        let x = e.sub(&e.sub(&e.square(slope), &t.0), &q.0);
        let y = e.sub(&e.mul(slope, &e.sub(&t.0, &x)), &t.1);
        (x, y)
    }

    /// Replaces each of some numbers by its inverse, with one inversion for all:
    /// the inverse of the product of all, times the product of the others.
    /// Returns nothing if one of them is zero.
    fn invert_all(&self, values: &mut [Pair<N>]) -> Option<()> {
        let e = &self.ext;
        // The products of all before each one.
        let mut before = Vec::with_capacity(values.len());
        let mut product = e.one();
        for value in values.iter() {
            before.push(product);
            product = e.mul(&product, value);
        }
        if product == e.zero() {
            return None;
        }
        let mut inverse = e.invert(&product);
        let mut i = values.len();
        while i > 0 {
            i -= 1;
            let own = e.mul(&inverse, &before[i]);
            inverse = e.mul(&inverse, &values[i]);
            values[i] = own;
        }
        Some(())
    }

    /// Doubles `t`, and returns the tangent there. `inverse` is that of twice t's y.
    fn double_step(&self, t: &mut TwistPoint<N>, inverse: &Pair<N>) -> [Pair<N>; 2] {
        let e = &self.ext;
        let square = e.square(&t.0);
        let triple = e.add(&e.add(&square, &square), &square);
        let slope = e.mul(&triple, inverse);
        let line = self.line(t, &slope);
        *t = self.third(t, t, &slope);
        line
    }

    /// Adds `q` to `t`, and returns the line through both. `inverse` is that of q's x minus
    /// t's x.
    fn add_step_with(
        &self,
        t: &mut TwistPoint<N>,
        q: &TwistPoint<N>,
        inverse: &Pair<N>,
    ) -> [Pair<N>; 2] {
        let e = &self.ext;
        let slope = e.mul(&e.sub(&q.1, &t.1), inverse);
        let line = self.line(t, &slope);
        *t = self.third(t, q, &slope);
        line
    }

    /// Multiplies `f` by the lines through each of `ends` and its one of `others`, and adds
    /// these to those. Returns nothing if some line is upright, or if two points are the same.
    pub fn add_all(
        &self,
        f: &Fe12<N>,
        ends: &mut [TwistPoint<N>],
        others: &[TwistPoint<N>],
        scaled: &[Scaled<N>],
    ) -> Option<Fe12<N>> {
        let e = &self.ext;
        let mut inverses = Vec::with_capacity(ends.len());
        for (t, q) in ends.iter().zip(others) {
            inverses.push(e.sub(&q.0, &t.0));
        }
        self.invert_all(&mut inverses)?;
        let mut f = *f;
        for (((t, q), p), inverse) in ends.iter_mut().zip(others).zip(scaled).zip(&inverses) {
            let line = self.add_step_with(t, q, inverse);
            f = self.mul_line_at(&f, &line, p);
        }
        Some(f)
    }

    /// The same for the tangents, which doubles all of `ends`.
    fn double_all(
        &self,
        f: &Fe12<N>,
        ends: &mut [TwistPoint<N>],
        scaled: &[Scaled<N>],
    ) -> Option<Fe12<N>> {
        let e = &self.ext;
        let mut inverses = Vec::with_capacity(ends.len());
        for t in ends.iter() {
            inverses.push(e.add(&t.1, &t.1));
        }
        self.invert_all(&mut inverses)?;
        let mut f = *f;
        for ((t, p), inverse) in ends.iter_mut().zip(scaled).zip(&inverses) {
            let line = self.double_step(t, inverse);
            f = self.mul_line_at(&f, &line, p);
        }
        Some(f)
    }

    /// The digits of a count for Miller's loop, all of them one or minus one. The latter are
    /// only there if that makes them fewer.
    pub fn loop_digits(count: u128) -> Digits {
        let count: Short = [count as u64, (count >> 64) as u64, 0, 0];
        let (signed, plain) = (digits(&count, false, 2), digits(&count, false, 1));
        let length = |digits: &Digits| {
            let is_set = |digit: &&i16| **digit != 0;
            digits.count + digits.digits.iter().filter(is_set).count()
        };
        if length(&signed) < length(&plain) {
            signed
        } else {
            plain
        }
    }

    /// The product of Miller's loops for a positive count and some pairs of
    /// points, and the points that they end at, which are the points of the twist
    /// times the count.
    ///
    /// Returns nothing if some step would divide by zero. That can't happen if
    /// all points have the pairing's order.
    pub fn miller_loop(
        &self,
        count: u128,
        points: &[TwistPoint<N>],
        scaled: &[Scaled<N>],
    ) -> Option<(Fe12<N>, Vec<TwistPoint<N>>)> {
        let digits = Self::loop_digits(count);
        let mut negatives = Vec::with_capacity(points.len());
        for q in points {
            negatives.push((q.0, self.ext.neg(&q.1)));
        }
        let mut f = self.one();
        let mut ends = points.to_vec();
        let mut i = digits.count.saturating_sub(1);
        while i > 0 {
            i -= 1;
            f = self.square(&f);
            f = self.double_all(&f, &mut ends, scaled)?;
            match digits.digits[i] {
                0 => {}
                1 => f = self.add_all(&f, &mut ends, points, scaled)?,
                _ => f = self.add_all(&f, &mut ends, &negatives, scaled)?,
            }
        }
        Some((f, ends))
    }

    /// The lines that Miller's loop for that count multiplies by for a point of the twist, in
    /// their order.
    pub fn lines(&self, count: u128, q: &TwistPoint<N>) -> Vec<[Pair<N>; 2]> {
        let e = &self.ext;
        let mut out = Vec::new();
        let digits = Self::loop_digits(count);
        let mut t = *q;
        let mut i = digits.count.saturating_sub(1);
        while i > 0 {
            i -= 1;
            let inverse = e.invert(&e.add(&t.1, &t.1));
            out.push(self.double_step(&mut t, &inverse));
            if digits.digits[i] != 0 {
                let other = if digits.digits[i] < 0 {
                    (q.0, e.neg(&q.1))
                } else {
                    *q
                };
                let inverse = e.invert(&e.sub(&other.0, &t.0));
                out.push(self.add_step_with(&mut t, &other, &inverse));
            }
        }
        out
    }

    /// The same product as from `miller_loop`, for points of the twist whose `lines` for this
    /// count are known.
    pub fn miller_loop_of(&self, count: u128, pairs: &[(&Vec<[Pair<N>; 2]>, Point<N>)]) -> Fe12<N> {
        let mut f = self.one();
        let scaled: Vec<Scaled<N>> = pairs.iter().map(|pair| self.scaled(&pair.1)).collect();
        let digits = Self::loop_digits(count);
        let mut at = 0;
        let mut i = digits.count.saturating_sub(1);
        while i > 0 {
            i -= 1;
            f = self.square(&f);
            let end = at + 1 + (digits.digits[i] != 0) as usize;
            while at < end {
                for ((lines, _), p) in pairs.iter().zip(&scaled) {
                    f = self.mul_line_at(&f, &lines[at], p);
                }
                at += 1;
            }
        }
        f
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::field::Field;
    use crate::{bls12381, bn254};
    use hashes::sha256;

    #[test]
    fn multiplies_as_coefficient_by_coefficient() {
        for (base, xi_real) in [(bls12381::FIELD, 1), (bls12381::FIELD, 9)] {
            multiplies_right(base, xi_real, xi_real == 1);
        }
        for xi_real in [1, 2, 9, 14] {
            multiplies_right(bn254::FIELD, xi_real, xi_real == 9);
        }
    }

    fn multiplies_right<const N: usize>(base: Field<N>, xi_real: u64, is_field: bool) {
        let ext = Extension { base };
        let tower = Tower::new(
            ext,
            Twist::Multiplied,
            xi_real,
            Tower::powers(&ext, xi_real),
        );
        let e = &tower.ext;
        let xi = e.small(xi_real, 1);
        let element = |seed: u64| {
            let mut out = tower.one();
            for (i, part) in out.iter_mut().enumerate() {
                let limbs = |j: u64| {
                    let hash = sha256(&(seed * 100 + 2 * i as u64 + j).to_be_bytes());
                    e.base.reduced(&crate::field::from_be_bytes(&hash))
                };
                *part = [limbs(0), limbs(1)];
            }
            out
        };
        for seed in 0..10 {
            let (a, b) = (element(seed), element(seed + 50));
            let mut wide = [e.zero(); 11];
            for i in 0..6 {
                for j in 0..6 {
                    wide[i + j] = e.add(&wide[i + j], &e.mul(&a[i], &b[j]));
                }
            }
            let mut slow = [e.zero(); 6];
            for i in 0..6 {
                slow[i] = wide[i];
                if i < 5 {
                    slow[i] = e.add(&slow[i], &e.mul(&wide[i + 6], &xi));
                }
            }
            assert!(tower.mul(&a, &b) == slow, "{seed}");
            assert!(tower.square(&a) == tower.mul(&a, &a));
            // Also of the smallest and the largest numbers.
            let largest = e.neg(&[e.base.value(&e.base.small(1)); 2]);
            for x in [
                a[0],
                b[1],
                e.zero(),
                largest,
                [largest[0], [0; N]],
                [[0; N], largest[0]],
            ] {
                assert!(tower.times_xi(&x) == e.mul(&x, &xi));
                let wide = e.mul_wide(&x, &b[0]);
                assert!(e.shrink(&tower.times_xi_wide(&wide)) == e.mul(&e.mul(&x, &b[0]), &xi));
            }
            // With another xi, the polynomials aren't a field.
            if is_field {
                let unitary = tower.easy_power(&a);
                assert!(tower.square_unitary(&unitary) == tower.mul(&unitary, &unitary));
                assert!(tower.mul(&a, &tower.invert(&a)) == tower.one());
            }
        }
    }
}
