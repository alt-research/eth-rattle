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

/// `a << shift` in `length` limbs, for a `shift` below 64.
fn shifted_left(a: &[u64], shift: u32, length: usize) -> Vec<u64> {
    let mut out = Vec::with_capacity(length);
    let mut below = 0u64;
    let mut i = 0;
    while i < length {
        let limb = if i < a.len() { a[i] } else { 0 };
        out.push(if shift == 0 {
            limb
        } else {
            limb << shift | below >> (64 - shift)
        });
        below = limb;
        i += 1;
    }
    out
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

/// The quotient and the remainder, by Knuth's algorithm D.
///
/// The divisor can't be zero. The results may have zero limbs at the top.
pub fn div_rem(a: &[u64], b: &[u64]) -> (Vec<u64>, Vec<u64>) {
    let m = significant(a);
    let n = significant(b);
    assert!(n > 0);
    if m < n {
        return (Vec::new(), a[..m].to_vec());
    }
    if n == 1 {
        return div_rem_limb(&a[..m], b[0]);
    }
    // Scale both so that the divisor's top bit is set. Then an estimate from
    // the top limbs is at most two too large.
    let shift = b[n - 1].leading_zeros();
    let divisor = shifted_left(&b[..n], shift, n);
    let mut rest = shifted_left(&a[..m], shift, m + 1);
    let top = divisor[n - 1] as u128;
    let next = divisor[n - 2] as u128;
    let mut quotient = vec![0u64; m - n + 1];
    let mut j = m - n + 1;
    while j > 0 {
        j -= 1;
        let high = (rest[j + n] as u128) << 64 | rest[j + n - 1] as u128;
        let mut digit = high / top;
        let mut left = high % top;
        while digit >> 64 != 0 || digit * next > (left << 64 | rest[j + n - 2] as u128) {
            digit -= 1;
            left += top;
            if left >> 64 != 0 {
                break;
            }
        }
        if sub_scaled(&mut rest, j, &divisor, digit as u64) {
            digit -= 1;
            add_back(&mut rest, j, &divisor);
        }
        quotient[j] = digit as u64;
    }
    // Undo the scaling of the remainder.
    let mut remainder = Vec::with_capacity(n);
    let mut i = 0;
    while i < n {
        remainder.push(if shift == 0 {
            rest[i]
        } else {
            rest[i] >> shift | rest[i + 1] << (64 - shift)
        });
        i += 1;
    }
    (quotient, remainder)
}

fn div_rem_limb(a: &[u64], b: u64) -> (Vec<u64>, Vec<u64>) {
    let mut quotient = vec![0u64; a.len()];
    let mut rest = 0u128;
    let mut i = a.len();
    while i > 0 {
        i -= 1;
        let current = rest << 64 | a[i] as u128;
        quotient[i] = (current / b as u128) as u64;
        rest = current % b as u128;
    }
    (quotient, vec![rest as u64])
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
