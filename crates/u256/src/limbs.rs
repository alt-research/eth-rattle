// Arithmetic on little-endian lists of 64-bit limbs.

/// The length of `a` without the zero limbs at its top.
fn significant(a: &[u64]) -> usize {
    let mut n = a.len();
    while n > 0 && a[n - 1] == 0 {
        n -= 1;
    }
    n
}

/// The number of bits up to the highest one that is set.
pub fn bit_len(a: &[u64]) -> usize {
    let n = significant(a);
    if n == 0 {
        0
    } else {
        64 * n - a[n - 1].leading_zeros() as usize
    }
}

/// `a << shift` in as many limbs as `out` has, for a `shift` below 64.
fn shift_left(a: &[u64], shift: u32, out: &mut [u64]) {
    let mut below = 0u64;
    let mut i = 0;
    while i < out.len() {
        let limb = if i < a.len() { a[i] } else { 0 };
        out[i] = if shift == 0 {
            limb
        } else {
            limb << shift | below >> (64 - shift)
        };
        below = limb;
        i += 1;
    }
}

/// `a >> shift` in as many limbs as `out` has, for a `shift` below 64.
fn shift_right(a: &[u64], shift: u32, out: &mut [u64]) {
    let mut i = 0;
    while i < out.len() {
        let above = if i + 1 < a.len() { a[i + 1] } else { 0 };
        out[i] = if shift == 0 {
            a[i]
        } else {
            a[i] >> shift | above << (64 - shift)
        };
        i += 1;
    }
}

pub fn mul_limbs(a: &[u64], b: &[u64]) -> Vec<u64> {
    let mut out = vec![0u64; a.len() + b.len()];
    let mut i = 0;
    while i < a.len() {
        let mut carry = 0u64;
        let mut j = 0;
        while j < b.len() {
            let term = a[i] as u128 * b[j] as u128 + out[i + j] as u128 + carry as u128;
            out[i + j] = term as u64;
            carry = (term >> 64) as u64;
            j += 1;
        }
        out[i + b.len()] = carry;
        i += 1;
    }
    out
}

/// The quotient and the remainder. The divisor can't be zero. The results may have zero
/// limbs at the top.
pub fn div_rem(a: &[u64], b: &[u64]) -> (Vec<u64>, Vec<u64>) {
    let m = significant(a);
    let n = significant(b);
    if m < n {
        return (Vec::new(), a[..m].to_vec());
    }
    let mut quotient = vec![0u64; m - n + 1];
    let mut remainder = vec![0u64; n];
    let mut divisor = vec![0u64; n];
    let mut rest = vec![0u64; m + 1];
    divide(
        &a[..m],
        &b[..n],
        &mut quotient,
        &mut remainder,
        &mut divisor,
        &mut rest,
    );
    (quotient, remainder)
}

/// The same for up to eight limbs and four, without any memory from the heap.
pub fn div_rem_short(a: &[u64], b: &[u64; 4]) -> ([u64; 8], [u64; 4]) {
    let m = significant(a);
    let n = significant(b);
    let mut quotient = [0u64; 8];
    let mut remainder = [0u64; 4];
    if m < n {
        remainder[..m].copy_from_slice(&a[..m]);
        return (quotient, remainder);
    }
    divide(
        &a[..m],
        &b[..n],
        &mut quotient[..m - n + 1],
        &mut remainder[..n],
        &mut [0u64; 4][..n],
        &mut [0u64; 9][..m + 1],
    );
    (quotient, remainder)
}

/// Knuth's algorithm D. `b` has no zero limb at its top, and no more limbs than `a`. The
/// last two are room for it to work in, with the lengths of `b`, and of `a` and one more.
fn divide(
    a: &[u64],
    b: &[u64],
    quotient: &mut [u64],
    remainder: &mut [u64],
    divisor: &mut [u64],
    rest: &mut [u64],
) {
    let n = b.len();
    assert!(n > 0 && b[n - 1] != 0);
    // Scale both so that the divisor's top bit is set. Then an estimate from
    // the top limbs is at most two too large.
    let shift = b[n - 1].leading_zeros();
    shift_left(b, shift, divisor);
    shift_left(a, shift, rest);
    let top = divisor[n - 1];
    let inverse = reciprocal(top);
    let mut j = quotient.len();
    if n == 1 {
        // All estimates are right.
        let mut left = rest[j];
        while j > 0 {
            j -= 1;
            (quotient[j], left) = divide_two(left, rest[j], top, inverse);
        }
        remainder[0] = left >> shift;
        return;
    }
    let next = divisor[n - 2] as u128;
    while j > 0 {
        j -= 1;
        let (mut digit, mut left, mut is_right) = if rest[j + n] < top {
            let (digit, left) = divide_two(rest[j + n], rest[j + n - 1], top, inverse);
            (digit, left, false)
        } else {
            let (left, is_right) = rest[j + n - 1].overflowing_add(top);
            (u64::MAX, left, is_right)
        };
        while !is_right && digit as u128 * next > (left as u128) << 64 | rest[j + n - 2] as u128 {
            digit -= 1;
            (left, is_right) = left.overflowing_add(top);
        }
        if sub_scaled(rest, j, divisor, digit) {
            digit -= 1;
            add_back(rest, j, divisor);
        }
        quotient[j] = digit;
    }
    // Undo the scaling of the remainder.
    shift_right(&rest[..n + 1], shift, remainder);
}

/// What `divide_two` has to know of a divisor whose top bit is set: `(2^128 - 1) / divisor`
/// without its top bit. This and that are from Moller and Granlund, "Improved division by
/// invariant integers". A short division gives a few bits, and each step more of them.
fn reciprocal(divisor: u64) -> u64 {
    let nine = (divisor >> 55) as u32;
    let forty = (divisor >> 24) + 1;
    let half = divisor.div_ceil(2);
    let a = (0x7fd00 / nine) as u64;
    let b = (a << 11) - ((a * a * forty) >> 40) - 1;
    let c = (b << 13) + ((b * ((1 << 60) - b * forty)) >> 47);
    let odd = if divisor % 2 == 1 { c / 2 } else { 0 };
    let error = odd.wrapping_sub(c.wrapping_mul(half));
    let d = (c << 31).wrapping_add(((c as u128 * error as u128) >> 65) as u64);
    let last = ((d as u128 + 1) * divisor as u128) >> 64;
    d.wrapping_sub(divisor).wrapping_sub(last as u64)
}

/// Divides two limbs, of which the high one is below the divisor, with just two products.
fn divide_two(high: u64, low: u64, divisor: u64, inverse: u64) -> (u64, u64) {
    let both = (high as u128) << 64 | low as u128;
    let estimate = (inverse as u128 * high as u128).wrapping_add(both);
    let mut digit = ((estimate >> 64) as u64).wrapping_add(1);
    let mut left = low.wrapping_sub(digit.wrapping_mul(divisor));
    if left > estimate as u64 {
        digit = digit.wrapping_sub(1);
        left = left.wrapping_add(divisor);
    }
    if left >= divisor {
        digit = digit.wrapping_add(1);
        left -= divisor;
    }
    (digit, left)
}

/// Subtracts `b * digit` from the limbs of `rest` from `at` on, and returns
/// whether the result wrapped.
fn sub_scaled(rest: &mut [u64], at: usize, b: &[u64], digit: u64) -> bool {
    let mut carry = 0u64;
    let mut borrow = false;
    let mut i = 0;
    while i < b.len() {
        let term = b[i] as u128 * digit as u128 + carry as u128;
        carry = (term >> 64) as u64;
        let (first, under) = rest[at + i].overflowing_sub(term as u64);
        let (second, under_again) = first.overflowing_sub(borrow as u64);
        rest[at + i] = second;
        borrow = under || under_again;
        i += 1;
    }
    let (first, under) = rest[at + i].overflowing_sub(carry);
    let (second, under_again) = first.overflowing_sub(borrow as u64);
    rest[at + i] = second;
    under || under_again
}

/// Adds `b` to the limbs of `rest` from `at` on, and drops the last carry.
fn add_back(rest: &mut [u64], at: usize, b: &[u64]) {
    let mut carry = 0u64;
    let mut i = 0;
    while i < b.len() {
        let sum = rest[at + i] as u128 + b[i] as u128 + carry as u128;
        rest[at + i] = sum as u64;
        carry = (sum >> 64) as u64;
        i += 1;
    }
    rest[at + i] = rest[at + i].wrapping_add(carry);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Checks that `a = quotient * b + remainder`, with a remainder that is below `b`.
    fn check(a: &[u64], b: &[u64]) {
        let (quotient, remainder) = div_rem(a, b);
        let mut sum = mul_limbs(&quotient, b);
        sum.resize(std::cmp::max(sum.len(), a.len()) + 1, 0);
        let mut carry = false;
        for (i, limb) in sum.iter_mut().enumerate() {
            let add = remainder.get(i).copied().unwrap_or(0);
            (*limb, carry) = limb.carrying_add(add, carry);
        }
        let size = significant(a);
        assert_eq!(sum[..significant(&sum)], a[..size], "{a:x?} / {b:x?}");
        let wrapped = {
            let mut rest = remainder.clone();
            rest.resize(b.len() + 1, 0);
            sub_scaled(&mut rest, 0, b, 1)
        };
        assert!(wrapped, "{a:x?} / {b:x?} leaves {remainder:x?}");
        if a.len() <= 8 && b.len() <= 4 {
            let mut divisor = [0; 4];
            divisor[..b.len()].copy_from_slice(b);
            let short = div_rem_short(a, &divisor);
            assert_eq!(
                short.0[..significant(&short.0)],
                quotient[..significant(&quotient)]
            );
            assert_eq!(
                short.1[..significant(&short.1)],
                remainder[..significant(&remainder)]
            );
        }
    }

    #[test]
    fn reciprocals_are_right() {
        let check = |divisor: u64| {
            let exact = (u128::MAX / divisor as u128) as u64;
            assert_eq!(reciprocal(divisor), exact, "{divisor:x}");
        };
        let mut seed = 3u64;
        for i in 0..1_000_000 {
            seed = seed.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(11);
            check(seed | 1 << 63);
            check(1 << 63 | i);
            check(u64::MAX - i);
            // Where the first estimate changes.
            check(1 << 63 | (i % 256) << 55 | i >> 8);
            check((1 << 63 | (i % 256) << 55).wrapping_sub(1 + (i >> 8)) | 1 << 63);
        }
    }

    #[test]
    fn divisions_are_right() {
        // Limbs where estimates are most likely to be wrong, and any others.
        let edges = [0, 1, 2, u64::MAX, u64::MAX - 1, 1 << 63, (1 << 63) - 1];
        let mut seed = 7u64;
        let mut limb = || {
            seed = seed.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(11);
            let place = (seed >> 60) as usize;
            edges.get(place).copied().unwrap_or(seed ^ seed >> 31)
        };
        for m in 0..10 {
            for n in 1..6 {
                for _ in 0..4000 {
                    let a: Vec<u64> = (0..m).map(|_| limb()).collect();
                    let b: Vec<u64> = (0..n).map(|_| limb()).collect();
                    if significant(&b) > 0 {
                        check(&a, &b);
                    }
                }
            }
        }
    }
}
