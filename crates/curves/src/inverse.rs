// Inverses modulo an odd number, by the division steps of Bernstein and Yang, "Fast
// constant-time gcd computation and modular inversion". This takes a different time for
// different numbers, as steps that only halve are done together.
//
// A step takes a number d and two numbers f and g, where f is odd, to
//   1 - d, g, (g - f) / 2   if d > 0 and g is odd,
//   1 + d, f, (g + f) / 2   if d <= 0 and g is odd,
//   1 + d, f, g / 2         if g is even.
// None of them changes the greatest common divisor. They get g to zero, and then f is the
// divisor or minus the divisor. What 62 steps do depends only on d and the low 62 bits of
// f and g. It is a multiplication by a matrix, divided by 2^62.

/// The numbers here have limbs of 62 bits, least significant first. Only the last limb
/// has a sign.
const BITS: u32 = 62;
const LOW: u64 = (1 << BITS) - 1;

/// Four numbers with a, b from the first row and c, d from the second. Those in a row
/// have absolute values with a sum of at most 2^62: a step doubles one row, and the other
/// becomes the sum or the difference of both, or stays.
struct Matrix {
    a: i64,
    b: i64,
    c: i64,
    d: i64,
}

/// Does 62 steps on the low bits of f and g. Returns their matrix times 2^62, and the new
/// `delta`.
fn divide(mut delta: i64, f: u64, g: u64) -> (i64, Matrix) {
    let (mut f, mut g) = (f, g);
    // These stand for numbers with a sign, and wrap like them.
    let (mut a, mut b, mut c, mut d) = (1u64, 0u64, 0u64, 1u64);
    let mut left = BITS;
    loop {
        // While g is even, a step halves it. Instead of halving a row, the other one is
        // doubled.
        let zeros = (g | 1 << left).trailing_zeros();
        g >>= zeros;
        a <<= zeros;
        b <<= zeros;
        delta = delta.wrapping_add(zeros as i64);
        left -= zeros;
        if left == 0 {
            break;
        }
        if delta > 0 {
            delta = delta.wrapping_neg();
            (f, g) = (g, f.wrapping_neg());
            (a, c) = (c, a.wrapping_neg());
            (b, d) = (d, b.wrapping_neg());
        }
        // The next 1 - delta steps all halve g or g + f. Together these add f times some
        // number to g. As f^2 is 1 + 8 k, the product f^2 (f^2 - 2) is 64 k^2 - 1. So minus
        // the inverse of f is f (f^2 - 2) modulo 64, and it gives up to six steps at once.
        let steps = std::cmp::min(std::cmp::min(left as i64, 1i64.wrapping_sub(delta)), 6);
        let minus_inverse = f.wrapping_mul(f.wrapping_mul(f).wrapping_sub(2));
        let times = g.wrapping_mul(minus_inverse) & ((1u64 << steps) - 1);
        g = g.wrapping_add(f.wrapping_mul(times));
        c = c.wrapping_add(a.wrapping_mul(times));
        d = d.wrapping_add(b.wrapping_mul(times));
    }
    let matrix = Matrix {
        a: a as i64,
        b: b as i64,
        c: c as i64,
        d: d as i64,
    };
    (delta, matrix)
}

fn wide(a: i64, b: i64) -> i128 {
    (a as i128).wrapping_mul(b as i128)
}

/// Multiplies f and g by the matrix, and divides them by 2^62. Only the first `length`
/// limbs are in use.
fn advance<const L: usize>(f: &mut [i64; L], g: &mut [i64; L], length: usize, m: &Matrix) {
    let mut first = wide(m.a, f[0]).wrapping_add(wide(m.b, g[0])) >> BITS;
    let mut second = wide(m.c, f[0]).wrapping_add(wide(m.d, g[0])) >> BITS;
    let mut i = 1;
    while i < L && i < length {
        first = first
            .wrapping_add(wide(m.a, f[i]))
            .wrapping_add(wide(m.b, g[i]));
        second = second
            .wrapping_add(wide(m.c, f[i]))
            .wrapping_add(wide(m.d, g[i]));
        f[i - 1] = (first as u64 & LOW) as i64;
        g[i - 1] = (second as u64 & LOW) as i64;
        first >>= BITS;
        second >>= BITS;
        i += 1;
    }
    f[i - 1] = first as i64;
    g[i - 1] = second as i64;
}

/// The same for two numbers x and y modulo p, where a multiple of p makes the products
/// divisible by 2^62.
///
/// If x and y are above -2 p and below p, they stay so. With p added to those below zero,
/// they are between -p and p, and so the products are between -2^62 p and 2^62 p. Then less
/// than 2^62 p is taken away.
fn advance_modulo<const L: usize>(
    x: &mut [i64; L],
    y: &mut [i64; L],
    m: &Matrix,
    p: &[i64; L],
    factor: u64,
) {
    let x_sign = x[L - 1] >> 63;
    let y_sign = y[L - 1] >> 63;
    let first_start = (m.a & x_sign).wrapping_add(m.b & y_sign);
    let second_start = (m.c & x_sign).wrapping_add(m.d & y_sign);
    let mut first = wide(m.a, x[0]).wrapping_add(wide(m.b, y[0]));
    let mut second = wide(m.c, x[0]).wrapping_add(wide(m.d, y[0]));
    // How many p to add. `factor` is minus the inverse of p.
    let to_add = |low: i128, start: i64| {
        let missing = (low as u64).wrapping_mul(factor);
        start.wrapping_sub(((start as u64).wrapping_sub(missing) & LOW) as i64)
    };
    let first_times = to_add(first, first_start);
    let second_times = to_add(second, second_start);
    first = first.wrapping_add(wide(first_times, p[0])) >> BITS;
    second = second.wrapping_add(wide(second_times, p[0])) >> BITS;
    let mut i = 1;
    while i < L {
        first = first
            .wrapping_add(wide(m.a, x[i]))
            .wrapping_add(wide(m.b, y[i]))
            .wrapping_add(wide(first_times, p[i]));
        second = second
            .wrapping_add(wide(m.c, x[i]))
            .wrapping_add(wide(m.d, y[i]))
            .wrapping_add(wide(second_times, p[i]));
        x[i - 1] = (first as u64 & LOW) as i64;
        y[i - 1] = (second as u64 & LOW) as i64;
        first >>= BITS;
        second >>= BITS;
        i += 1;
    }
    x[L - 1] = first as i64;
    y[L - 1] = second as i64;
}

fn split<const N: usize, const L: usize>(a: &[u64; N]) -> [i64; L] {
    let mut out = [0; L];
    let mut i = 0;
    while i < L {
        let (limb, shift) = (i * 62 / 64, i * 62 % 64);
        if limb < N {
            let mut bits = a[limb] >> shift;
            if shift > 2 && limb + 1 < N {
                bits |= a[limb + 1] << (64 - shift);
            }
            out[i] = (bits & LOW) as i64;
        }
        i += 1;
    }
    out
}

/// The reverse, for a number that isn't below zero.
fn join<const N: usize, const L: usize>(a: &[i64; L]) -> [u64; N] {
    let mut out = [0; N];
    let mut i = 0;
    while i < L {
        let (limb, shift) = (i * 62 / 64, i * 62 % 64);
        if limb < N {
            out[limb] |= (a[i] as u64) << shift;
            if shift > 2 && limb + 1 < N {
                out[limb + 1] |= a[i] as u64 >> (64 - shift);
            }
        }
        i += 1;
    }
    out
}

/// `a` or `-a` modulo p, for a number between -2 p and p.
fn settle<const L: usize>(a: &[i64; L], is_minus: bool, p: &[i64; L]) -> [i64; L] {
    // First to between -p and p, then with the right sign, and then to at least zero.
    let mut out = *a;
    let mut round = 0;
    while round < 2 {
        let is_below = out[L - 1] < 0;
        let is_turned = round == 0 && is_minus;
        let mut carry = 0i64;
        let mut i = 0;
        while i < L {
            let sum = if is_below {
                out[i].wrapping_add(p[i])
            } else {
                out[i]
            };
            let signed = if is_turned { sum.wrapping_neg() } else { sum };
            let limb = signed.wrapping_add(carry);
            if i < L - 1 {
                out[i] = (limb as u64 & LOW) as i64;
                carry = limb >> BITS;
            } else {
                out[i] = limb;
            }
            i += 1;
        }
        round += 1;
    }
    out
}

fn find<const N: usize, const L: usize>(
    a: &[u64; N],
    p: &[u64; N],
    factor: u64,
    scale: &[u64; N],
) -> [u64; N] {
    let modulus: [i64; L] = split(p);
    let mut f = modulus;
    let mut g: [i64; L] = split(a);
    // At each point x a = f scale and y a = g scale, modulo p.
    let mut x = [0; L];
    let mut y: [i64; L] = split(scale);
    let mut delta = 1;
    let mut length = L;
    loop {
        let mut any = 0;
        let mut i = 0;
        while i < length {
            any |= g[i];
            i += 1;
        }
        if any == 0 {
            break;
        }
        let matrix;
        (delta, matrix) = divide(delta, f[0] as u64, g[0] as u64);
        advance(&mut f, &mut g, length, &matrix);
        advance_modulo(&mut x, &mut y, &matrix, &modulus, factor);
        // Both get shorter. A last limb that is only a sign moves to the one before.
        let (f_last, g_last) = (f[length - 1], g[length - 1]);
        if length > 1 && f_last == f_last >> 63 && g_last == g_last >> 63 {
            length -= 1;
            f[length - 1] |= f_last << BITS;
            g[length - 1] |= g_last << BITS;
        }
    }
    // Now f is one or minus one, or a was zero and so is x.
    join(&settle(&x, f[length - 1] < 0, &modulus))
}

/// `scale / a` modulo an odd prime p, or zero if `a` is zero. Both are below p, and
/// `factor` is minus the inverse of p modulo 2^64.
pub fn inverse<const N: usize>(
    a: &[u64; N],
    p: &[u64; N],
    factor: u64,
    scale: &[u64; N],
) -> [u64; N] {
    // The limbs have room for numbers between -2 p and 2 p.
    if N <= 4 {
        find::<N, 5>(a, p, factor, scale)
    } else {
        find::<N, 7>(a, p, factor, scale)
    }
}
