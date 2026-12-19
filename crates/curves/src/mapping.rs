// The maps of RFC 9380 from field elements to points of BLS12-381, by the
// simplified method of Shallue, van de Woestijne and Ulas. They lead to a
// curve with other coefficients, and an isogeny leads from there to the
// right one.

use crate::constants::{
    G1_SSWU_A, G1_SSWU_B, G1_X_DEN, G1_X_NUM, G1_Y_DEN, G1_Y_NUM, G2_X_DEN, G2_X_NUM, G2_Y_DEN,
    G2_Y_NUM,
};
use crate::field::{Arithmetic, Extension, Fe, Fe2, Field};
use crate::point::{Affine, Curve};

/// A point of y^2 = x^3 + a x + b, for a fixed `z` that isn't a square.
fn simplified_swu<F: Arithmetic>(
    f: &F,
    a: &F::Element,
    b: &F::Element,
    z: &F::Element,
    u: &F::Element,
) -> (F::Element, F::Element) {
    let curve = Curve {
        field: f,
        a: *a,
        b: *b,
    };
    let zu2 = f.mul(z, &f.mul(u, u));
    let divisor = f.add(&f.mul(&zu2, &zu2), &zu2);
    let mut x = if divisor == f.zero() {
        f.mul(b, &f.invert(&f.mul(z, a)))
    } else {
        let scale = f.mul(&f.neg(b), &f.invert(a));
        f.mul(&scale, &f.add(&f.one(), &f.invert(&divisor)))
    };
    let mut y = match f.sqrt(&curve.right_side(&x)) {
        Some(y) => y,
        None => {
            // One of the two candidates always works.
            x = f.mul(&zu2, &x);
            f.sqrt(&curve.right_side(&x)).unwrap()
        }
    };
    if f.is_odd(&y) != f.is_odd(u) {
        y = f.neg(&y);
    }
    (x, y)
}

/// A polynomial at `x`, from its constant coefficient up.
fn evaluate<F: Arithmetic>(f: &F, coefficients: &[F::Element], x: &F::Element) -> F::Element {
    let mut result = f.zero();
    let mut i = coefficients.len();
    while i > 0 {
        i -= 1;
        result = f.add(&f.mul(&result, x), &coefficients[i]);
    }
    result
}

/// Applies an isogeny, given as four polynomials. The second and the fourth
/// are the denominators.
fn isogeny<F: Arithmetic>(
    f: &F,
    maps: &[Vec<F::Element>; 4],
    x: &F::Element,
    y: &F::Element,
) -> Affine<F::Element> {
    let x_divisor = evaluate(f, &maps[1], x);
    let y_divisor = evaluate(f, &maps[3], x);
    if x_divisor == f.zero() || y_divisor == f.zero() {
        return None;
    }
    let new_x = f.mul(&evaluate(f, &maps[0], x), &f.invert(&x_divisor));
    let new_y = f.mul(&evaluate(f, &maps[2], x), &f.invert(&y_divisor));
    Some((new_x, f.mul(y, &new_y)))
}

pub fn map_to_g1(f: &Field<6>, u: &Fe) -> Affine<Fe> {
    let (x, y) = simplified_swu(
        f,
        &f.reduced(&G1_SSWU_A),
        &f.reduced(&G1_SSWU_B),
        &f.small(11),
        u,
    );
    let read = |from: &[Fe], is_monic: bool| {
        let mut out = Vec::new();
        for value in from {
            out.push(f.reduced(value));
        }
        if is_monic {
            out.push(f.one());
        }
        out
    };
    let maps = [
        read(&G1_X_NUM, false),
        read(&G1_X_DEN, true),
        read(&G1_Y_NUM, false),
        read(&G1_Y_DEN, true),
    ];
    isogeny(f, &maps, &x, &y)
}

pub fn map_to_g2(e: &Extension<6>, u: &Fe2) -> Affine<Fe2> {
    let f = &e.base;
    let (x, y) = simplified_swu(
        e,
        &e.small(0, 240),
        &e.small(1012, 1012),
        &e.neg(&e.small(2, 1)),
        u,
    );
    let read = |from: &[[Fe; 2]], is_monic: bool| {
        let mut out = Vec::new();
        for value in from {
            out.push([f.reduced(&value[0]), f.reduced(&value[1])]);
        }
        if is_monic {
            out.push(e.one());
        }
        out
    };
    let maps = [
        read(&G2_X_NUM, false),
        read(&G2_X_DEN, true),
        read(&G2_Y_NUM, false),
        read(&G2_Y_DEN, true),
    ];
    isogeny(e, &maps, &x, &y)
}
