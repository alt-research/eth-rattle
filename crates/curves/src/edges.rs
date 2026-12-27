// The functions of a field that promise something for more than elements: products that aren't
// reduced yet, sums of many, and factors as large as the modulus or larger. Each is compared
// with plain numbers, at the largest inputs that it allows and at others.

use crate::field::{AnyField, Arithmetic, Extension, Field, Pair, Wide, is_at_least};
use crate::{bls12381, bn254, secp256k1, secp256r1};

/// A number of 1024 bits, from its lowest limb.
type Long = [u64; 16];

fn long(a: &[u64]) -> Long {
    let mut out = [0; 16];
    out[..a.len()].copy_from_slice(a);
    out
}

fn plus(a: &Long, b: &Long) -> Long {
    let mut out = [0; 16];
    let mut carry = false;
    for i in 0..16 {
        (out[i], carry) = a[i].carrying_add(b[i], carry);
    }
    assert!(!carry);
    out
}

fn minus(a: &Long, b: &Long) -> Long {
    let mut out = [0; 16];
    let mut borrow = false;
    for i in 0..16 {
        (out[i], borrow) = a[i].borrowing_sub(b[i], borrow);
    }
    assert!(!borrow);
    out
}

fn is_below(a: &Long, b: &Long) -> bool {
    a.iter().rev().lt(b.iter().rev())
}

fn product(a: &[u64], b: &[u64]) -> Long {
    let mut out = [0; 16];
    for (i, digit) in b.iter().enumerate() {
        let mut carry = 0;
        for (j, limb) in a.iter().enumerate() {
            (out[i + j], carry) = limb.carrying_mul_add(*digit, out[i + j], carry);
        }
        out[i + a.len()] = carry;
    }
    out
}

/// What is left of a number, by taking away the modulus times all powers of two.
fn rest<const N: usize>(a: &Long, modulus: &[u64; N]) -> [u64; N] {
    let mut out = [0; 16];
    let modulus = long(modulus);
    for i in (0..1024).rev() {
        out = plus(&out, &out);
        out[0] |= a[i / 64] >> (i % 64) & 1;
        if !is_below(&out, &modulus) {
            out = minus(&out, &modulus);
        }
    }
    out[..N].try_into().unwrap()
}

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(11);
        self.0 ^ self.0 >> 31
    }

    /// Any number up to `most`. Every other one is at an edge.
    fn up_to<const N: usize>(&mut self, most: &[u64; N]) -> [u64; N] {
        let small = self.next() >> 60 & 1;
        match self.next() >> 60 {
            0..4 => *most,
            4 | 5 => minus(&long(most), &long(&[small + 1]))[..N]
                .try_into()
                .unwrap(),
            6 | 7 => long(&[small])[..N].try_into().unwrap(),
            _ => loop {
                let mut out = [0; N];
                for (limb, top) in out.iter_mut().zip(most) {
                    *limb = match self.next() >> 60 {
                        0 | 1 => 0,
                        2 | 3 => u64::MAX,
                        // The upper limbs of the number are often those of the largest one.
                        4..8 => *top,
                        _ => self.next(),
                    };
                }
                if !is_at_least(&out, most) {
                    return out;
                }
                // Too large, most likely because of the highest limb.
                out[N - 1] = self.next() % most[N - 1];
                if !is_at_least(&out, most) {
                    return out;
                }
            },
        }
    }
}

/// Whether `found` is the number `right` divided by 2^(64 N), and reduced.
fn check<const N: usize, const IS_FULL: bool>(
    field: &AnyField<N, IS_FULL>,
    found: &[u64; N],
    right: &Long,
) {
    assert!(!is_at_least(found, &field.modulus), "{found:x?}");
    let mut shifted = [0; 16];
    shifted[N..2 * N].copy_from_slice(found);
    let p = &field.modulus;
    assert_eq!(rest(&shifted, p), rest(right, p), "{found:x?} {right:x?}");
}

fn check_sums<const N: usize, const T: usize, const IS_FULL: bool>(
    field: &AnyField<N, IS_FULL>,
    random: &mut Random,
) {
    for round in 0..400 {
        let mut a = [[0; N]; T];
        let mut b = [[0; N]; T];
        let mut right = [0; 16];
        for i in 0..T {
            // First with all factors as large as they may be.
            a[i] = field.modulus;
            b[i] = field.modulus;
            if round > 0 {
                a[i] = random.up_to(&field.modulus);
                b[i] = random.up_to(&field.modulus);
            }
            right = plus(&right, &product(&a[i], &b[i]));
        }
        let found = field.sum_of_products(&a.each_ref(), &b.each_ref());
        check(field, &found, &right);
    }
}

/// `has_multiples` is for the fields of which small multiples are needed.
fn check_field<const N: usize, const IS_FULL: bool>(
    field: &AnyField<N, IS_FULL>,
    has_multiples: bool,
) {
    let random = &mut Random(3);
    let p = &field.modulus;
    let any = [u64::MAX; N];
    let less = minus(&long(p), &long(&[1]))[..N].try_into().unwrap();
    // The modulus times 2^(64 N), which is what a `Wide` stays below.
    let mut limit = [0; 16];
    limit[N..2 * N].copy_from_slice(p);
    let mut old: Option<(Wide<N>, Long)> = None;
    for round in 0..1000 {
        // One factor of a product may be any number, for `mul` the second.
        let a = if round < 2 { any } else { random.up_to(&any) };
        let b = if round < 2 { less } else { random.up_to(&less) };
        let right = product(&a, &b);
        check(field, &field.mul(&b, &a), &right);
        let wide = field.mul_wide(&a, &b);
        check(field, &field.shrink(&wide), &right);
        if !is_at_least(&a, p) {
            check(field, &field.square(&a), &product(&a, &a));
        }

        // Sums, differences and small multiples of what isn't reduced stay right.
        let (other, value) = old.unwrap_or((wide, right));
        check(
            field,
            &field.shrink(&field.add_wide(&wide, &other)),
            &plus(&right, &value),
        );
        let difference = plus(&right, &minus(&limit, &value));
        check(
            field,
            &field.shrink(&field.sub_wide(&wide, &other)),
            &difference,
        );
        check(
            field,
            &field.shrink(&field.minus_wide(&other)),
            &minus(&limit, &value),
        );
        // Small multiples too.
        let times = if has_multiples { random.next() % 15 } else { 0 };
        let (several, sum) = if has_multiples {
            let sum = plus(&value, &product(&right[..15], &[times]));
            (field.times_and_add_wide(&wide, times, &other), sum)
        } else {
            (other, value)
        };
        check(field, &field.shrink(&several), &sum);
        // The next round goes on with one of these, whose upper half can have any value.
        old = Some(match round % 4 {
            0 => (wide, right),
            1 => (
                field.sub_wide(&wide, &other),
                long_rest(&difference, &limit),
            ),
            2 => (several, long_rest(&sum, &limit)),
            _ => (field.minus_wide(&wide), minus(&limit, &right)),
        });
    }
}

/// Sums and small multiples of elements, or of the modulus in place of zero.
fn check_multiples<const N: usize, const IS_FULL: bool>(field: &AnyField<N, IS_FULL>) {
    let random = &mut Random(7);
    let p = &field.modulus;
    for round in 0..8000 {
        let a = if round < 15 { *p } else { random.up_to(p) };
        let b = if round < 15 { *p } else { random.up_to(p) };
        let times = if round < 15 {
            round
        } else {
            random.next() % 15
        };
        let sum = plus(&long(&b), &product(&a, &[times]));
        let found = field.times_and_add(&a, times, &b);
        assert_eq!(found, rest(&sum, p), "{a:x?} {times} {b:x?}");
    }
    check_sums::<N, 1, IS_FULL>(field, random);
    check_sums::<N, 2, IS_FULL>(field, random);
    check_sums::<N, 3, IS_FULL>(field, random);
    check_sums::<N, 4, IS_FULL>(field, random);
    check_sums::<N, 6, IS_FULL>(field, random);
    check_sums::<N, 8, IS_FULL>(field, random);
}

/// A number below 16 times the limit, less the limit as often as it fits.
fn long_rest(a: &Long, limit: &Long) -> Long {
    let mut out = *a;
    while !is_below(&out, limit) {
        out = minus(&out, limit);
    }
    out
}

/// Products in the extension, where the sums of two elements aren't reduced before they are
/// multiplied.
fn check_extension<const N: usize>(field: &Field<N>) {
    let ext = Extension { base: *field };
    let random = &mut Random(5);
    let less = minus(&long(&field.modulus), &long(&[1]))[..N]
        .try_into()
        .unwrap();
    let mut limit = [0; 16];
    limit[N..2 * N].copy_from_slice(&field.modulus);
    let right = |a: &Pair<N>, b: &Pair<N>| {
        [
            plus(
                &product(&a[0], &b[0]),
                &minus(&limit, &product(&a[1], &b[1])),
            ),
            plus(&product(&a[0], &b[1]), &product(&a[1], &b[0])),
        ]
    };
    for round in 0..3000 {
        let mut pair = || {
            [0; 2].map(|_| {
                if round == 0 {
                    less
                } else {
                    random.up_to(&less)
                }
            })
        };
        let (a, b) = (pair(), pair());
        let products = [
            (ext.mul(&a, &b), right(&a, &b)),
            (ext.shrink(&ext.mul_wide(&a, &b)), right(&a, &b)),
            (ext.square(&a), right(&a, &a)),
            (ext.shrink(&ext.square_wide(&a)), right(&a, &a)),
        ];
        for (found, right) in products {
            check(field, &found[0], &right[0]);
            check(field, &found[1], &right[1]);
        }
    }
}

#[test]
fn fields_keep_their_promises() {
    check_field(&bls12381::FIELD, true);
    check_field(&bls12381::SCALARS, true);
    check_field(&bn254::FIELD, true);
    check_field(&bn254::SCALARS, true);
    check_field(&secp256k1::SCALARS, false);
    check_field(&secp256r1::FIELD, false);
    check_field(&secp256r1::SCALARS, false);
}

#[test]
fn multiples_are_right() {
    check_multiples(&bls12381::FIELD);
    check_multiples(&bls12381::SCALARS);
    check_multiples(&bn254::FIELD);
    check_multiples(&bn254::SCALARS);
}

/// What `reduce_small` leaves can be above 2^256 for these, as their moduli are just below that,
/// and the bit above is lost. Only the pairings' fields need it so far.
#[test]
fn multiples_are_right_next_to_the_highest_modulus() {
    check_multiples(&secp256k1::SCALARS);
    check_multiples(&secp256r1::FIELD);
    check_multiples(&secp256r1::SCALARS);
}

#[test]
fn extensions_keep_their_promises() {
    check_extension(&bls12381::FIELD);
    check_extension(&bn254::FIELD);
}
