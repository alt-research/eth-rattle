// Powers modulo a number of any size, for the precompiled contract.
//
// An even modulus is an odd number times a power of two. The result is worked out modulo
// each of the two, and these say what it is modulo their product, as they have no common
// divisor.

use crate::limbs::{bit_len, div_rem, mul_limbs};

/// The first `length` limbs of a number, with zeros if it has fewer.
fn resized(a: &[u64], length: usize) -> Vec<u64> {
    let mut out = a.to_vec();
    out.resize(length, 0);
    out
}

/// Takes `b` away from `a`, which wraps, and says whether it did. Both have the same length.
fn subtract(a: &mut [u64], b: &[u64]) -> bool {
    let mut borrow = false;
    for (limb, other) in a.iter_mut().zip(b) {
        (*limb, borrow) = limb.borrowing_sub(*other, borrow);
    }
    borrow
}

/// Minus the inverse of an odd number, modulo 2^64.
fn minus_inverse(odd: u64) -> u64 {
    // An odd number is its own inverse modulo 8. Newton's iteration doubles the number of
    // correct bits each time.
    let mut inverse = odd;
    let mut i = 0;
    while i < 5 {
        let error = odd.wrapping_mul(inverse);
        inverse = inverse.wrapping_mul(2u64.wrapping_sub(error));
        i += 1;
    }
    inverse.wrapping_neg()
}

/// `a b / 2^(64 n)` modulo an odd modulus of n limbs, by Montgomery's method. For each limb of
/// `b`, it adds the product with `a` and the multiple of the modulus that makes the lowest
/// limb zero, and drops that limb. All numbers have n limbs, and `a` and `b` are below the
/// modulus.
fn multiply_odd(a: &[u64], b: &[u64], modulus: &[u64], factor: u64, out: &mut [u64]) {
    out.fill(0);
    let mut is_over = false;
    for digit in b {
        let (low, mut carry) = a[0].carrying_mul_add(*digit, out[0], 0);
        let scale = low.wrapping_mul(factor);
        let (_, mut other_carry) = scale.carrying_mul_add(modulus[0], low, 0);
        let n = out.len();
        let (a, modulus) = (&a[..n], &modulus[..n]);
        let mut j = 1;
        while j < n {
            let limb;
            (limb, carry) = a[j].carrying_mul_add(*digit, out[j], carry);
            (out[j - 1], other_carry) = scale.carrying_mul_add(modulus[j], limb, other_carry);
            j += 1;
        }
        // Before each step the sum is below twice the modulus, so one more bit holds it.
        (out[n - 1], is_over) = carry.carrying_add(other_carry, is_over);
    }
    if is_over || !is_below(out, modulus) {
        subtract(out, modulus);
    }
}

fn is_below(a: &[u64], b: &[u64]) -> bool {
    let mut i = a.len();
    while i > 0 {
        i -= 1;
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    false
}

/// The low limbs of `a b`, as many as `out` has. All three have the same length.
fn multiply_low(a: &[u64], b: &[u64], out: &mut [u64]) {
    out.fill(0);
    let n = out.len();
    let mut i = 0;
    while i < n {
        let mut carry = 0;
        for (limb, other) in out[i..].iter_mut().zip(b) {
            (*limb, carry) = a[i].carrying_mul_add(*other, *limb, carry);
        }
        i += 1;
    }
}

/// `base` to the power of a number that isn't zero, where `multiply` writes a product to its
/// last argument. It takes up to four bits at a time, of which the last is a one, so that it
/// needs only odd powers.
fn raise(
    base: &[u64],
    exponent: &[u64],
    multiply: impl Fn(&[u64], &[u64], &mut [u64]),
) -> Vec<u64> {
    let is_set = |i: usize| (exponent[i / 64] >> (i % 64)) & 1 == 1;
    let mut above = bit_len(exponent);
    let mut next = vec![0; base.len()];
    let mut powers = vec![base.to_vec()];
    if above > 8 {
        let mut square = vec![0; base.len()];
        multiply(base, base, &mut square);
        while powers.len() < 8 {
            multiply(&powers[powers.len() - 1], &square, &mut next);
            powers.push(next.clone());
        }
    }
    let width = if above > 8 { 4 } else { 1 };
    let mut result = Vec::new();
    while above > 0 {
        let mut at = above - 1;
        if is_set(at) {
            at = above.saturating_sub(width);
            while !is_set(at) {
                at += 1;
            }
        }
        let mut digit = 0;
        while above > at {
            above -= 1;
            digit = 2 * digit + is_set(above) as usize;
            if !result.is_empty() {
                multiply(&result, &result, &mut next);
                std::mem::swap(&mut result, &mut next);
            }
        }
        if digit > 0 {
            let power = &powers[digit / 2];
            if result.is_empty() {
                result.extend_from_slice(power);
            } else {
                multiply(&result, power, &mut next);
                std::mem::swap(&mut result, &mut next);
            }
        }
    }
    result
}

/// The power modulo an odd number, whose last limb isn't zero.
fn power_odd(base: &[u64], exponent: &[u64], modulus: &[u64]) -> Vec<u64> {
    let n = modulus.len();
    let factor = minus_inverse(modulus[0]);
    // In Montgomery's form, a number is multiplied by 2^(64 n).
    let mut shifted = vec![0; n];
    shifted.extend_from_slice(&div_rem(base, modulus).1);
    let base = resized(&div_rem(&shifted, modulus).1, n);
    let result = raise(&base, exponent, |a, b, out| {
        multiply_odd(a, b, modulus, factor, out)
    });
    let mut one = vec![0; n];
    one[0] = 1;
    let mut out = vec![0; n];
    multiply_odd(&result, &one, modulus, factor, &mut out);
    out
}

/// The inverse of an odd number modulo 2^(64 n).
fn inverse_low(odd: &[u64], n: usize) -> Vec<u64> {
    // If x is the inverse modulo 2^k, then x (2 - odd x) is the inverse modulo 2^(2 k).
    let mut inverse = vec![minus_inverse(odd[0]).wrapping_neg()];
    while inverse.len() < n {
        let length = std::cmp::min(2 * inverse.len(), n);
        let old = resized(&inverse, length);
        let mut product = vec![0; length];
        multiply_low(&resized(odd, length), &old, &mut product);
        let mut rest = vec![0; length];
        rest[0] = 2;
        subtract(&mut rest, &product);
        inverse = vec![0; length];
        multiply_low(&old, &rest, &mut inverse);
    }
    inverse
}

/// `base` to the power of `exponent`, modulo a number that isn't zero. The result may have
/// zero limbs at the top.
pub fn pow_mod(base: &[u64], exponent: &[u64], modulus: &[u64]) -> Vec<u64> {
    let length = bit_len(modulus).div_ceil(64);
    assert!(length > 0);
    let modulus = &modulus[..length];
    if bit_len(exponent) == 0 {
        return div_rem(&[1], modulus).1;
    }
    // Split the modulus into an odd number times 2^twos.
    let mut twos = 0;
    while modulus[twos / 64] >> (twos % 64) & 1 == 0 {
        twos += 1;
    }
    if twos == 0 {
        return power_odd(base, exponent, modulus);
    }
    let mut odd = Vec::with_capacity(length);
    let (skipped, shift) = (twos / 64, twos % 64);
    let mut i = skipped;
    while i < length {
        let above = if shift > 0 && i + 1 < length {
            modulus[i + 1] << (64 - shift)
        } else {
            0
        };
        odd.push(modulus[i] >> shift | above);
        i += 1;
    }
    odd.truncate(bit_len(&odd).div_ceil(64));

    let n = twos.div_ceil(64);
    let mut rest = raise(&resized(base, n), exponent, multiply_low);
    // The result is first + odd x, where x = (rest - first) / odd modulo 2^twos. That is less
    // than odd 2^twos.
    let first = if odd == [1] {
        vec![0]
    } else {
        power_odd(base, exponent, &odd)
    };
    subtract(&mut rest, &resized(&first, n));
    let mut x = vec![0; n];
    multiply_low(&rest, &inverse_low(&odd, n), &mut x);
    if shift > 0 {
        x[n - 1] &= (1 << shift) - 1;
    }
    let mut out = mul_limbs(&odd, &x);
    let mut carry = false;
    for (i, limb) in out.iter_mut().enumerate() {
        let add = if i < first.len() { first[i] } else { 0 };
        (*limb, carry) = limb.carrying_add(add, carry);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The power by squaring and dividing, one bit after another.
    fn slow(base: &[u64], exponent: &[u64], modulus: &[u64]) -> Vec<u64> {
        let base = div_rem(base, modulus).1;
        let mut result = div_rem(&[1], modulus).1;
        for i in (0..bit_len(exponent)).rev() {
            result = div_rem(&mul_limbs(&result, &result), modulus).1;
            if (exponent[i / 64] >> (i % 64)) & 1 == 1 {
                result = div_rem(&mul_limbs(&result, &base), modulus).1;
            }
        }
        result
    }

    fn trimmed(mut a: Vec<u64>) -> Vec<u64> {
        a.truncate(bit_len(&a).div_ceil(64));
        a
    }

    fn check(base: &[u64], exponent: &[u64], modulus: &[u64]) {
        assert_eq!(
            trimmed(pow_mod(base, exponent, modulus)),
            trimmed(slow(base, exponent, modulus)),
            "{base:x?} ^ {exponent:x?} % {modulus:x?}"
        );
    }

    struct Random(u64);

    impl Random {
        fn limb(&mut self) -> u64 {
            self.0 = self.0.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(11);
            // Some limbs are full or empty, where carries are most likely to go wrong.
            match self.0 >> 60 {
                1 | 2 => 0,
                3 | 4 => u64::MAX,
                _ => self.0 ^ self.0 >> 31,
            }
        }

        fn number(&mut self, length: usize) -> Vec<u64> {
            (0..length).map(|_| self.limb()).collect()
        }
    }

    #[test]
    fn small_powers_are_right() {
        for modulus in 1..40 {
            for base in 0..42 {
                for exponent in 0..20 {
                    check(&[base], &[exponent], &[modulus]);
                }
            }
        }
        check(&[], &[], &[1]);
        check(&[], &[], &[7, 0]);
        check(&[], &[5], &[7, 0, 0]);
        check(&[0, 0], &[0, 0], &[0, 1]);
    }

    #[test]
    fn powers_are_right() {
        let mut random = Random(7);
        for round in 0..4000 {
            let length = 1 + round % 9;
            let mut modulus = random.number(length);
            match round % 5 {
                // Odd, with and without the top bit.
                0 => modulus[0] |= 1,
                1 => {
                    modulus[0] |= 1;
                    modulus[length - 1] |= 1 << 63;
                }
                // Divisible by 2^64 or more, or a power of two.
                2 => modulus[..length / 2].fill(0),
                3 => {
                    modulus.fill(0);
                    modulus[random.limb() as usize % length] = 1 << (random.limb() % 64);
                }
                _ => {}
            }
            if bit_len(&modulus) == 0 {
                modulus[length - 1] = 2;
            }
            let base = random.number(round / 7 % 12);
            let mut exponent = random.number(round / 3 % 4);
            if round % 2 == 0 {
                exponent.truncate(1);
                if let Some(limb) = exponent.first_mut() {
                    *limb >>= random.limb() % 64;
                }
            }
            check(&base, &exponent, &modulus);
            // A base that is as good as minus one, zero or one.
            let mut less = modulus.clone();
            subtract(&mut less, &resized(&[1], length));
            check(&less, &exponent, &modulus);
            check(&modulus, &exponent, &modulus);
        }
    }

    #[test]
    fn long_powers_are_right() {
        let mut random = Random(9);
        for length in [16, 17, 64, 128] {
            for twos in [0, 1, 63, 64, 65, 64 * length - 1] {
                let mut modulus = random.number(length);
                modulus[length - 1] |= 1 << 63;
                modulus[..twos / 64].fill(0);
                modulus[twos / 64] = (modulus[twos / 64] | 1) << (twos % 64);
                check(&random.number(length), &random.number(1), &modulus);
            }
        }
    }
}
