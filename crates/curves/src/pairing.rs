// The ate pairing on curves of embedding degree 12 whose twist has degree
// six, which covers BN254 and BLS12-381.
//
// An element of the top field is a polynomial in w of degree five over the
// quadratic extension, where w^6 is a fixed non-residue xi.

use crate::field::{Arithmetic, Extension, Pair};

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
    /// The real part of xi, where w^6 is xi. It is small, and the other part is one.
    xi_real: u32,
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

/// Three coefficients of w and their places. The third one is a one.
struct Line<const N: usize> {
    places: [usize; 3],
    values: [Pair<N>; 2],
}

impl<const N: usize> Tower<N> {
    /// A tower with xi = `xi_real` + u. `gamma` has the powers of
    /// xi^((p - 1) / 6), from the zeroth.
    pub fn new(ext: Extension<N>, twist: Twist, xi_real: u32, gamma: [Pair<N>; 6]) -> Tower<N> {
        Tower {
            ext,
            twist,
            xi_real,
            gamma,
        }
    }

    /// Works out the powers for `new`.
    #[cfg(test)]
    pub fn powers(ext: &Extension<N>, xi_real: u32) -> [Pair<N>; 6] {
        let xi = ext.small(xi_real as u64, 1);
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

    /// Multiplies by xi, with additions only.
    fn times_xi(&self, a: &Pair<N>) -> Pair<N> {
        let f = &self.ext.base;
        if self.xi_real == 1 {
            return [f.sub(&a[0], &a[1]), f.add(&a[0], &a[1])];
        }
        let (mut real, mut other) = ([0; N], [0; N]);
        let mut bit = 32 - self.xi_real.leading_zeros();
        while bit > 0 {
            bit -= 1;
            real = f.add(&real, &real);
            other = f.add(&other, &other);
            if (self.xi_real >> bit) & 1 == 1 {
                real = f.add(&real, &a[0]);
                other = f.add(&other, &a[1]);
            }
        }
        [f.sub(&real, &a[1]), f.add(&other, &a[0])]
    }

    /// Replaces w^6 and the powers above it.
    fn fold(&self, wide: &[Pair<N>; 11]) -> Fe12<N> {
        let e = &self.ext;
        let mut out = [e.zero(); 6];
        let mut i = 0;
        while i < 6 {
            out[i] = wide[i];
            if i < 5 {
                out[i] = e.add(&out[i], &self.times_xi(&wide[i + 6]));
            }
            i += 1;
        }
        out
    }

    /// The product of two polynomials of degree two, by Karatsuba's method.
    fn mul_three(&self, a: &[Pair<N>], b: &[Pair<N>]) -> [Pair<N>; 5] {
        let e = &self.ext;
        let v0 = e.mul(&a[0], &b[0]);
        let v1 = e.mul(&a[1], &b[1]);
        let v2 = e.mul(&a[2], &b[2]);
        let cross = |i: usize, j: usize| e.mul(&e.add(&a[i], &a[j]), &e.add(&b[i], &b[j]));
        [
            v0,
            e.sub(&e.sub(&cross(0, 1), &v0), &v1),
            e.add(&e.sub(&e.sub(&cross(0, 2), &v0), &v2), &v1),
            e.sub(&e.sub(&cross(1, 2), &v1), &v2),
            v2,
        ]
    }

    /// By Karatsuba's method on the halves, and again on their three
    /// coefficients, which takes 18 products.
    pub fn mul(&self, a: &Fe12<N>, b: &Fe12<N>) -> Fe12<N> {
        let e = &self.ext;
        let low = self.mul_three(&a[..3], &b[..3]);
        let high = self.mul_three(&a[3..], &b[3..]);
        let sum_a = [
            e.add(&a[0], &a[3]),
            e.add(&a[1], &a[4]),
            e.add(&a[2], &a[5]),
        ];
        let sum_b = [
            e.add(&b[0], &b[3]),
            e.add(&b[1], &b[4]),
            e.add(&b[2], &b[5]),
        ];
        let middle = self.mul_three(&sum_a, &sum_b);
        let mut wide = [e.zero(); 11];
        let mut i = 0;
        while i < 5 {
            wide[i] = e.add(&wide[i], &low[i]);
            wide[i + 6] = e.add(&wide[i + 6], &high[i]);
            let cross = e.sub(&e.sub(&middle[i], &low[i]), &high[i]);
            wide[i + 3] = e.add(&wide[i + 3], &cross);
            i += 1;
        }
        self.fold(&wide)
    }

    /// With v for w^2, this is the square of e + o w for the polynomials e and o
    /// in v of the even and the odd coefficients: e^2 + v o^2 + 2 e o w. The
    /// first part is (e + o) (e + v o) - e o - v e o, so two products do.
    fn square(&self, a: &Fe12<N>) -> Fe12<N> {
        let e = &self.ext;
        // Replaces v^3 and v^4.
        let fold = |wide: &[Pair<N>; 5]| {
            [
                e.add(&wide[0], &self.times_xi(&wide[3])),
                e.add(&wide[1], &self.times_xi(&wide[4])),
                wide[2],
            ]
        };
        let even = [a[0], a[2], a[4]];
        let odd = [a[1], a[3], a[5]];
        let shifted = [self.times_xi(&a[5]), a[1], a[3]];
        let product = fold(&self.mul_three(&even, &odd));
        let sums = [
            e.add(&even[0], &odd[0]),
            e.add(&even[1], &odd[1]),
            e.add(&even[2], &odd[2]),
        ];
        let others = [
            e.add(&even[0], &shifted[0]),
            e.add(&even[1], &shifted[1]),
            e.add(&even[2], &shifted[2]),
        ];
        let both = fold(&self.mul_three(&sums, &others));
        let shifted_product = [self.times_xi(&product[2]), product[0], product[1]];
        let mut out = [e.zero(); 6];
        let mut i = 0;
        while i < 3 {
            out[2 * i] = e.sub(&e.sub(&both[i], &product[i]), &shifted_product[i]);
            out[2 * i + 1] = e.add(&product[i], &product[i]);
            i += 1;
        }
        out
    }

    /// (a + b y)^2 where y^2 is xi.
    fn square_pair(&self, a: &Pair<N>, b: &Pair<N>) -> (Pair<N>, Pair<N>) {
        let e = &self.ext;
        let (aa, bb) = (e.square(a), e.square(b));
        let sum = e.square(&e.add(a, b));
        (
            e.add(&aa, &self.times_xi(&bb)),
            e.sub(&e.sub(&sum, &aa), &bb),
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

    /// A power of an element that conjugation inverts.
    pub fn pow_unitary(&self, a: &Fe12<N>, exponent: &[u64]) -> Fe12<N> {
        let mut result = self.one();
        let mut i = 64 * exponent.len();
        while i > 0 {
            i -= 1;
            result = self.square_unitary(&result);
            if (exponent[i / 64] >> (i % 64)) & 1 == 1 {
                result = self.mul(&result, a);
            }
        }
        result
    }

    fn mul_line(&self, a: &Fe12<N>, line: &Line<N>) -> Fe12<N> {
        let e = &self.ext;
        let mut wide = [e.zero(); 11];
        let mut i = 0;
        while i < 6 {
            let mut j = 0;
            while j < 2 {
                let place = i + line.places[j];
                wide[place] = e.add(&wide[place], &e.mul(&a[i], &line.values[j]));
                j += 1;
            }
            let place = i + line.places[2];
            wide[place] = e.add(&wide[place], &a[i]);
            i += 1;
        }
        self.fold(&wide)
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

    /// The line through `t` of the given slope, at the curve's point `p`, up
    /// to a factor that the final exponentiation removes.
    fn line(&self, t: &TwistPoint<N>, slope: &Pair<N>, p: &Scaled<N>) -> Line<N> {
        let e = &self.ext;
        let constant = e.scale(&e.sub(&e.mul(slope, &t.0), &t.1), &p.one_by_y);
        let linear = e.neg(&e.scale(slope, &p.x_by_y));
        match self.twist {
            Twist::Divided => Line {
                places: [1, 3, 0],
                values: [linear, constant],
            },
            Twist::Multiplied => Line {
                places: [0, 2, 3],
                values: [constant, linear],
            },
        }
    }

    /// The point whose line of that slope meets both `t` and `q`.
    fn third(&self, t: &TwistPoint<N>, q: &TwistPoint<N>, slope: &Pair<N>) -> TwistPoint<N> {
        let e = &self.ext;
        let x = e.sub(&e.sub(&e.mul(slope, slope), &t.0), &q.0);
        let y = e.sub(&e.mul(slope, &e.sub(&t.0, &x)), &t.1);
        (x, y)
    }

    /// Replaces each of some numbers by its inverse, with one inversion for all:
    /// the inverse of the product of all, times the product of the others.
    fn invert_all(&self, values: &mut [Pair<N>]) {
        let e = &self.ext;
        // The products of all before each one.
        let mut before = Vec::with_capacity(values.len());
        let mut product = e.one();
        for value in values.iter() {
            before.push(product);
            product = e.mul(&product, value);
        }
        let mut inverse = e.invert(&product);
        let mut i = values.len();
        while i > 0 {
            i -= 1;
            let own = e.mul(&inverse, &before[i]);
            inverse = e.mul(&inverse, &values[i]);
            values[i] = own;
        }
    }

    /// Multiplies `f` by the tangent at `t`, and doubles `t`. `inverse` is that
    /// of twice t's y.
    fn double_step(
        &self,
        f: &Fe12<N>,
        t: &mut TwistPoint<N>,
        p: &Scaled<N>,
        inverse: &Pair<N>,
    ) -> Fe12<N> {
        let e = &self.ext;
        let square = e.mul(&t.0, &t.0);
        let triple = e.add(&e.add(&square, &square), &square);
        let slope = e.mul(&triple, inverse);
        let line = self.line(t, &slope, p);
        *t = self.third(t, t, &slope);
        self.mul_line(f, &line)
    }

    /// Multiplies `f` by the line through `t` and `q`, and adds `q` to `t`.
    /// `inverse` is that of q's x minus t's x.
    fn add_step_with(
        &self,
        f: &Fe12<N>,
        t: &mut TwistPoint<N>,
        q: &TwistPoint<N>,
        p: &Scaled<N>,
        inverse: &Pair<N>,
    ) -> Fe12<N> {
        let e = &self.ext;
        let slope = e.mul(&e.sub(&q.1, &t.1), inverse);
        let line = self.line(t, &slope, p);
        *t = self.third(t, q, &slope);
        self.mul_line(f, &line)
    }

    /// Multiplies `f` by the line through `t` and `q`, and adds `q` to `t`.
    pub fn add_step(
        &self,
        f: &Fe12<N>,
        t: &mut TwistPoint<N>,
        q: &TwistPoint<N>,
        p: &Scaled<N>,
    ) -> Fe12<N> {
        let inverse = self.ext.invert(&self.ext.sub(&q.0, &t.0));
        self.add_step_with(f, t, q, p, &inverse)
    }

    /// The product of Miller's loops for a positive count and some pairs of
    /// points, and the points that they end at.
    ///
    /// All points must be of the pairing's order, so that no step meets
    /// infinity. Then nothing is divided by zero either.
    pub fn miller_loop(
        &self,
        count: u128,
        pairs: &[(TwistPoint<N>, Point<N>)],
    ) -> (Fe12<N>, Vec<TwistPoint<N>>) {
        let e = &self.ext;
        let mut f = self.one();
        let mut ends: Vec<TwistPoint<N>> = pairs.iter().map(|pair| pair.0).collect();
        let scaled: Vec<Scaled<N>> = pairs.iter().map(|pair| self.scaled(&pair.1)).collect();
        let mut inverses = vec![e.zero(); pairs.len()];
        let mut i = 127 - count.leading_zeros();
        while i > 0 {
            i -= 1;
            f = self.square(&f);
            for (inverse, t) in inverses.iter_mut().zip(&ends) {
                *inverse = e.add(&t.1, &t.1);
            }
            self.invert_all(&mut inverses);
            for ((t, p), inverse) in ends.iter_mut().zip(&scaled).zip(&inverses) {
                f = self.double_step(&f, t, p, inverse);
            }
            if (count >> i) & 1 == 1 {
                for ((inverse, t), (q, _)) in inverses.iter_mut().zip(&ends).zip(pairs) {
                    *inverse = e.sub(&q.0, &t.0);
                }
                self.invert_all(&mut inverses);
                for (((t, (q, _)), p), inverse) in
                    ends.iter_mut().zip(pairs).zip(&scaled).zip(&inverses)
                {
                    f = self.add_step_with(&f, t, q, p, inverse);
                }
            }
        }
        (f, ends)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bls12381;
    use hashes::sha256;

    #[test]
    fn multiplies_as_coefficient_by_coefficient() {
        let ext = Extension {
            base: bls12381::FIELD,
        };
        let tower = Tower::new(ext, Twist::Multiplied, 1, Tower::powers(&ext, 1));
        let e = &tower.ext;
        let xi = e.small(1, 1);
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
            assert!(tower.times_xi(&a[0]) == e.mul(&a[0], &xi));
            let unitary = tower.easy_power(&a);
            assert!(tower.square_unitary(&unitary) == tower.mul(&unitary, &unitary));
            assert!(tower.mul(&a, &tower.invert(&a)) == tower.one());
        }
    }
}
