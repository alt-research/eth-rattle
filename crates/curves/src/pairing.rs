// The ate pairing on curves of embedding degree 12 whose twist has degree
// six, which covers BN254 and BLS12-381.
//
// An element of the top field is a polynomial in w of degree five over the
// quadratic extension, where w^6 is a fixed non-residue xi.

use crate::field::{Arithmetic, Extension, FE_ZERO, Fe, Fe2};

pub type Fe12 = [Fe2; 6];

/// Which power of w maps the twist to the curve.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Twist {
    /// x w^2 and y w^3, where the twist's b is b / xi.
    Divided,
    /// x / w^2 and y / w^3, where the twist's b is b xi.
    Multiplied,
}

pub struct Tower {
    pub ext: Extension,
    pub twist: Twist,
    xi: Fe2,
    /// Powers of xi^((p - 1) / 6), from the zeroth.
    pub gamma: [Fe2; 6],
}

/// A point of the twist, not at infinity.
pub type TwistPoint = (Fe2, Fe2);

/// Three coefficients of w and their places.
struct Line {
    places: [usize; 3],
    values: [Fe2; 3],
}

impl Tower {
    pub fn new(ext: Extension, twist: Twist, xi: Fe2) -> Tower {
        // (p - 1) / 6, by dividing (p - 1) / 2 by three from the top.
        let mut exponent = ext.base.exponent(-1, 1);
        let mut rest = 0u128;
        let mut i = 6;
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
        Tower {
            ext,
            twist,
            xi,
            gamma,
        }
    }

    pub fn one(&self) -> Fe12 {
        let mut out = [self.ext.zero(); 6];
        out[0] = self.ext.one();
        out
    }

    /// Replaces w^6 and the powers above it.
    fn fold(&self, wide: &[Fe2; 11]) -> Fe12 {
        let e = &self.ext;
        let mut out = [e.zero(); 6];
        let mut i = 0;
        while i < 6 {
            out[i] = wide[i];
            if i < 5 {
                out[i] = e.add(&out[i], &e.mul(&wide[i + 6], &self.xi));
            }
            i += 1;
        }
        out
    }

    pub fn mul(&self, a: &Fe12, b: &Fe12) -> Fe12 {
        let e = &self.ext;
        let mut wide = [e.zero(); 11];
        let mut i = 0;
        while i < 6 {
            let mut j = 0;
            while j < 6 {
                wide[i + j] = e.add(&wide[i + j], &e.mul(&a[i], &b[j]));
                j += 1;
            }
            i += 1;
        }
        self.fold(&wide)
    }

    fn square(&self, a: &Fe12) -> Fe12 {
        let e = &self.ext;
        let mut wide = [e.zero(); 11];
        let mut i = 0;
        while i < 6 {
            wide[2 * i] = e.add(&wide[2 * i], &e.mul(&a[i], &a[i]));
            let twice = e.add(&a[i], &a[i]);
            let mut j = i + 1;
            while j < 6 {
                wide[i + j] = e.add(&wide[i + j], &e.mul(&twice, &a[j]));
                j += 1;
            }
            i += 1;
        }
        self.fold(&wide)
    }

    fn mul_line(&self, a: &Fe12, line: &Line) -> Fe12 {
        let e = &self.ext;
        let mut wide = [e.zero(); 11];
        let mut i = 0;
        while i < 6 {
            let mut j = 0;
            while j < 3 {
                let place = i + line.places[j];
                wide[place] = e.add(&wide[place], &e.mul(&a[i], &line.values[j]));
                j += 1;
            }
            i += 1;
        }
        self.fold(&wide)
    }

    /// The power p^6, which negates w.
    pub fn conjugate(&self, a: &Fe12) -> Fe12 {
        let mut out = *a;
        let mut i = 1;
        while i < 6 {
            out[i] = self.ext.neg(&a[i]);
            i += 2;
        }
        out
    }

    /// The power p.
    pub fn frobenius(&self, a: &Fe12) -> Fe12 {
        let e = &self.ext;
        let mut out = *a;
        let mut i = 0;
        while i < 6 {
            out[i] = e.mul(&e.conjugate(&a[i]), &self.gamma[i]);
            i += 1;
        }
        out
    }

    fn invert(&self, a: &Fe12) -> Fe12 {
        let e = &self.ext;
        // The product has only even powers of w, so it is x + y v + z v^2
        // where v is w^2.
        let conjugate = self.conjugate(a);
        let norm = self.mul(a, &conjugate);
        let (x, y, z) = (&norm[0], &norm[2], &norm[4]);
        let t0 = e.sub(&e.mul(x, x), &e.mul(&self.xi, &e.mul(y, z)));
        let t1 = e.sub(&e.mul(&self.xi, &e.mul(z, z)), &e.mul(x, y));
        let t2 = e.sub(&e.mul(y, y), &e.mul(x, z));
        let cross = e.add(&e.mul(z, &t1), &e.mul(y, &t2));
        let scale = e.invert(&e.add(&e.mul(x, &t0), &e.mul(&self.xi, &cross)));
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
    pub fn pow(&self, a: &Fe12, exponent: &[u64]) -> Fe12 {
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
    pub fn easy_power(&self, a: &Fe12) -> Fe12 {
        let first = self.mul(&self.conjugate(a), &self.invert(a));
        self.mul(&self.frobenius(&self.frobenius(&first)), &first)
    }

    /// The line through `t` of the given slope, at the curve's point `p`, up
    /// to a factor that the final exponentiation removes.
    fn line(&self, t: &TwistPoint, slope: &Fe2, p: &(Fe, Fe)) -> Line {
        let e = &self.ext;
        let constant = e.sub(&e.mul(slope, &t.0), &t.1);
        let linear = e.neg(&e.scale(slope, &p.0));
        let height = [p.1, FE_ZERO];
        match self.twist {
            Twist::Divided => Line {
                places: [0, 1, 3],
                values: [height, linear, constant],
            },
            Twist::Multiplied => Line {
                places: [0, 2, 3],
                values: [constant, linear, height],
            },
        }
    }

    /// The point whose line of that slope meets both `t` and `q`.
    fn third(&self, t: &TwistPoint, q: &TwistPoint, slope: &Fe2) -> TwistPoint {
        let e = &self.ext;
        let x = e.sub(&e.sub(&e.mul(slope, slope), &t.0), &q.0);
        let y = e.sub(&e.mul(slope, &e.sub(&t.0, &x)), &t.1);
        (x, y)
    }

    /// Multiplies `f` by the tangent at `t`, and doubles `t`.
    pub fn double_step(&self, f: &Fe12, t: &mut TwistPoint, p: &(Fe, Fe)) -> Fe12 {
        let e = &self.ext;
        let square = e.mul(&t.0, &t.0);
        let triple = e.add(&e.add(&square, &square), &square);
        let slope = e.mul(&triple, &e.invert(&e.add(&t.1, &t.1)));
        let line = self.line(t, &slope, p);
        *t = self.third(t, t, &slope);
        self.mul_line(f, &line)
    }

    /// Multiplies `f` by the line through `t` and `q`, and adds `q` to `t`.
    pub fn add_step(&self, f: &Fe12, t: &mut TwistPoint, q: &TwistPoint, p: &(Fe, Fe)) -> Fe12 {
        let e = &self.ext;
        let slope = e.mul(&e.sub(&q.1, &t.1), &e.invert(&e.sub(&q.0, &t.0)));
        let line = self.line(t, &slope, p);
        *t = self.third(t, q, &slope);
        self.mul_line(f, &line)
    }

    /// Miller's loop for a positive count, and the point that it ends at.
    ///
    /// Both points must be of the pairing's order, so that no step meets
    /// infinity.
    pub fn miller_loop(&self, count: u128, q: &TwistPoint, p: &(Fe, Fe)) -> (Fe12, TwistPoint) {
        let mut f = self.one();
        let mut t = *q;
        let mut i = 127 - count.leading_zeros();
        while i > 0 {
            i -= 1;
            f = self.square(&f);
            f = self.double_step(&f, &mut t, p);
            if (count >> i) & 1 == 1 {
                f = self.add_step(&f, &mut t, q, p);
            }
        }
        (f, t)
    }
}
