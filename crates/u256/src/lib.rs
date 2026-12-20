// 256-bit unsigned integers with the semantics of the EVM, and division of
// integers of any length, which modular exponentiation needs too.
//
// Plain loops and fixed-size arrays only, so the file builds with both rustc
// and the Rattle Rust dialect.

mod limbs;
mod powers;

pub use limbs::{bit_len, div_rem, mul_limbs};
pub use powers::pow_mod;

use std::cmp::Ordering;

use limbs::div_rem_short;

/// Four 64-bit limbs, least significant first.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct U256 {
    pub limbs: [u64; 4],
}

pub const ZERO: U256 = U256 {
    limbs: [0, 0, 0, 0],
};
pub const ONE: U256 = U256 {
    limbs: [1, 0, 0, 0],
};
pub const MAX: U256 = U256 {
    limbs: [
        0xffffffffffffffff,
        0xffffffffffffffff,
        0xffffffffffffffff,
        0xffffffffffffffff,
    ],
};

impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &U256) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for U256 {
    fn cmp(&self, other: &U256) -> Ordering {
        let mut i = 4;
        while i > 0 {
            i -= 1;
            if self.limbs[i] < other.limbs[i] {
                return Ordering::Less;
            }
            if self.limbs[i] > other.limbs[i] {
                return Ordering::Greater;
            }
        }
        Ordering::Equal
    }
}

/// `a + b + carry` as a limb and the carry out.
fn add_carry(a: u64, b: u64, carry: u64) -> (u64, u64) {
    let sum = a as u128 + b as u128 + carry as u128;
    (sum as u64, (sum >> 64) as u64)
}

/// `a - b - borrow` as a limb and the borrow out.
fn sub_borrow(a: u64, b: u64, borrow: u64) -> (u64, u64) {
    let (first, under) = a.overflowing_sub(b);
    let (second, under_again) = first.overflowing_sub(borrow);
    (second, (under || under_again) as u64)
}

/// The eight bytes from `at` on as a big-endian number.
fn limb_at(bytes: &[u8; 32], at: usize) -> u64 {
    let mut limb = [0u8; 8];
    limb.copy_from_slice(&bytes[at..at + 8]);
    u64::from_be_bytes(limb)
}

impl U256 {
    pub fn from_u64(value: u64) -> U256 {
        U256 {
            limbs: [value, 0, 0, 0],
        }
    }

    pub fn from_u128(value: u128) -> U256 {
        U256 {
            limbs: [value as u64, (value >> 64) as u64, 0, 0],
        }
    }

    pub fn from_bool(value: bool) -> U256 {
        U256::from_u64(value as u64)
    }

    pub fn is_zero(&self) -> bool {
        self.limbs[0] | self.limbs[1] | self.limbs[2] | self.limbs[3] == 0
    }

    /// The value, if it fits in 64 bits.
    pub fn to_u64(&self) -> Option<u64> {
        if self.limbs[1] | self.limbs[2] | self.limbs[3] == 0 {
            Some(self.limbs[0])
        } else {
            None
        }
    }

    /// The value, or the largest `u64` if it doesn't fit.
    pub fn saturating_u64(&self) -> u64 {
        self.to_u64().unwrap_or(u64::MAX)
    }

    /// Reads a big-endian number of at most 32 bytes. Any more are ignored.
    pub fn from_be_slice(bytes: &[u8]) -> U256 {
        // Most are short: the numbers that code pushes.
        if bytes.len() <= 8 {
            let mut limb = 0;
            for byte in bytes {
                limb = limb << 8 | *byte as u64;
            }
            return U256::from_u64(limb);
        }
        let mut all = [0u8; 32];
        let count = std::cmp::min(bytes.len(), 32);
        all[32 - count..].copy_from_slice(&bytes[..count]);
        U256::from_be_bytes(&all)
    }

    pub fn from_be_bytes(bytes: &[u8; 32]) -> U256 {
        U256 {
            limbs: [
                limb_at(bytes, 24),
                limb_at(bytes, 16),
                limb_at(bytes, 8),
                limb_at(bytes, 0),
            ],
        }
    }

    pub fn to_be_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[..8].copy_from_slice(&self.limbs[3].to_be_bytes());
        out[8..16].copy_from_slice(&self.limbs[2].to_be_bytes());
        out[16..24].copy_from_slice(&self.limbs[1].to_be_bytes());
        out[24..].copy_from_slice(&self.limbs[0].to_be_bytes());
        out
    }

    /// The low 20 bytes, which is how the EVM reads an address.
    pub fn to_address(&self) -> [u8; 20] {
        let mut out = [0u8; 20];
        out.copy_from_slice(&self.to_be_bytes()[12..]);
        out
    }

    /// The number of bits up to the highest one that is set.
    pub fn bits(&self) -> u32 {
        let mut i = 4;
        while i > 0 {
            i -= 1;
            if self.limbs[i] != 0 {
                return 64 * (i as u32) + 64 - self.limbs[i].leading_zeros();
            }
        }
        0
    }

    pub fn bit(&self, index: usize) -> bool {
        index < 256 && (self.limbs[index / 64] >> (index % 64)) & 1 == 1
    }

    pub fn overflowing_add(&self, other: &U256) -> (U256, bool) {
        let mut limbs = [0u64; 4];
        let mut carry = 0;
        let mut i = 0;
        while i < 4 {
            let (limb, out) = add_carry(self.limbs[i], other.limbs[i], carry);
            limbs[i] = limb;
            carry = out;
            i += 1;
        }
        (U256 { limbs }, carry != 0)
    }

    pub fn overflowing_sub(&self, other: &U256) -> (U256, bool) {
        let mut limbs = [0u64; 4];
        let mut borrow = 0;
        let mut i = 0;
        while i < 4 {
            let (limb, out) = sub_borrow(self.limbs[i], other.limbs[i], borrow);
            limbs[i] = limb;
            borrow = out;
            i += 1;
        }
        (U256 { limbs }, borrow != 0)
    }

    pub fn wrapping_add(&self, other: &U256) -> U256 {
        self.overflowing_add(other).0
    }

    pub fn wrapping_sub(&self, other: &U256) -> U256 {
        self.overflowing_sub(other).0
    }

    pub fn checked_add(&self, other: &U256) -> Option<U256> {
        match self.overflowing_add(other) {
            (sum, false) => Some(sum),
            _ => None,
        }
    }

    pub fn checked_sub(&self, other: &U256) -> Option<U256> {
        match self.overflowing_sub(other) {
            (difference, false) => Some(difference),
            _ => None,
        }
    }

    pub fn wrapping_neg(&self) -> U256 {
        ZERO.wrapping_sub(self)
    }

    /// All 512 bits of the product.
    pub fn full_mul(&self, other: &U256) -> [u64; 8] {
        let mut out = [0u64; 8];
        let mut i = 0;
        while i < 4 {
            let mut carry = 0u64;
            let mut j = 0;
            while j < 4 {
                let term = self.limbs[i] as u128 * other.limbs[j] as u128
                    + out[i + j] as u128
                    + carry as u128;
                out[i + j] = term as u64;
                carry = (term >> 64) as u64;
                j += 1;
            }
            out[i + 4] = carry;
            i += 1;
        }
        out
    }

    pub fn wrapping_mul(&self, other: &U256) -> U256 {
        let mut limbs = [0u64; 4];
        let mut i = 0;
        while i < 4 {
            let mut carry = 0u64;
            let mut j = 0;
            while i + j < 4 {
                let term = self.limbs[i] as u128 * other.limbs[j] as u128
                    + limbs[i + j] as u128
                    + carry as u128;
                limbs[i + j] = term as u64;
                carry = (term >> 64) as u64;
                j += 1;
            }
            i += 1;
        }
        U256 { limbs }
    }

    pub fn checked_mul(&self, other: &U256) -> Option<U256> {
        let wide = self.full_mul(other);
        if wide[4] | wide[5] | wide[6] | wide[7] == 0 {
            Some(low_half(&wide))
        } else {
            None
        }
    }

    /// The quotient and the remainder. As in the EVM, both are zero if
    /// `divisor` is.
    pub fn div_rem(&self, divisor: &U256) -> (U256, U256) {
        if divisor.is_zero() {
            return (ZERO, ZERO);
        }
        if *self < *divisor {
            return (ZERO, *self);
        }
        if self.limbs[1] | self.limbs[2] | self.limbs[3] == 0 {
            // The divisor is no larger, so it has one limb too.
            let (a, b) = (self.limbs[0], divisor.limbs[0]);
            return (U256::from_u64(a / b), U256::from_u64(a % b));
        }
        let (quotient, limbs) = div_rem_short(&self.limbs, &divisor.limbs);
        (low_half(&quotient), U256 { limbs })
    }

    pub fn div(&self, divisor: &U256) -> U256 {
        self.div_rem(divisor).0
    }

    pub fn rem(&self, divisor: &U256) -> U256 {
        self.div_rem(divisor).1
    }

    /// Whether the number is negative in two's complement.
    pub fn is_negative(&self) -> bool {
        self.limbs[3] >> 63 == 1
    }

    /// The absolute value in two's complement.
    fn magnitude(&self) -> U256 {
        if self.is_negative() {
            self.wrapping_neg()
        } else {
            *self
        }
    }

    /// Signed division, which rounds to zero. The smallest number divided by
    /// minus one wraps to itself.
    pub fn signed_div(&self, divisor: &U256) -> U256 {
        let quotient = self.magnitude().div(&divisor.magnitude());
        if self.is_negative() != divisor.is_negative() {
            quotient.wrapping_neg()
        } else {
            quotient
        }
    }

    /// The signed remainder, which has the sign of the dividend.
    pub fn signed_rem(&self, divisor: &U256) -> U256 {
        let remainder = self.magnitude().rem(&divisor.magnitude());
        if self.is_negative() {
            remainder.wrapping_neg()
        } else {
            remainder
        }
    }

    pub fn signed_less(&self, other: &U256) -> bool {
        if self.is_negative() != other.is_negative() {
            self.is_negative()
        } else {
            *self < *other
        }
    }

    /// `(self + other) % modulus` without wrapping, or zero if `modulus` is.
    pub fn add_mod(&self, other: &U256, modulus: &U256) -> U256 {
        if modulus.is_zero() {
            return ZERO;
        }
        let (sum, carry) = self.overflowing_add(other);
        if !carry {
            return sum.rem(modulus);
        }
        let wide = [sum.limbs[0], sum.limbs[1], sum.limbs[2], sum.limbs[3], 1];
        let (_, limbs) = div_rem_short(&wide, &modulus.limbs);
        U256 { limbs }
    }

    /// `(self * other) % modulus` without wrapping, or zero if `modulus` is.
    pub fn mul_mod(&self, other: &U256, modulus: &U256) -> U256 {
        if modulus.is_zero() {
            return ZERO;
        }
        let (_, limbs) = div_rem_short(&self.full_mul(other), &modulus.limbs);
        U256 { limbs }
    }

    pub fn wrapping_pow(&self, exponent: &U256) -> U256 {
        let mut result = ONE;
        let mut i = exponent.bits() as usize;
        while i > 0 {
            i -= 1;
            result = result.wrapping_mul(&result);
            if exponent.bit(i) {
                result = result.wrapping_mul(self);
            }
        }
        result
    }

    /// Copies the sign bit of the byte at `index`, counted from the least
    /// significant, into all the higher bytes.
    pub fn sign_extend(&self, index: &U256) -> U256 {
        match index.to_u64() {
            Some(byte) if byte < 31 => {
                let sign = 8 * byte as usize + 7;
                let mask = ONE.shl(sign + 1).wrapping_sub(&ONE);
                if self.bit(sign) {
                    self.or(&mask.not())
                } else {
                    self.and(&mask)
                }
            }
            _ => *self,
        }
    }

    /// The byte at `index`, counted from the most significant, or zero past
    /// the end.
    pub fn byte(&self, index: &U256) -> U256 {
        match index.to_u64() {
            Some(i) if i < 32 => U256::from_u64(self.to_be_bytes()[i as usize] as u64),
            _ => ZERO,
        }
    }

    pub fn shl(&self, amount: usize) -> U256 {
        if amount >= 256 {
            return ZERO;
        }
        let words = amount / 64;
        let bits = amount % 64;
        let mut limbs = [0u64; 4];
        let mut i = words;
        while i < 4 {
            limbs[i] = self.limbs[i - words] << bits;
            if bits > 0 && i > words {
                limbs[i] |= self.limbs[i - words - 1] >> (64 - bits);
            }
            i += 1;
        }
        U256 { limbs }
    }

    pub fn shr(&self, amount: usize) -> U256 {
        if amount >= 256 {
            return ZERO;
        }
        let words = amount / 64;
        let bits = amount % 64;
        let mut limbs = [0u64; 4];
        let mut i = 0;
        while i + words < 4 {
            limbs[i] = self.limbs[i + words] >> bits;
            if bits > 0 && i + words + 1 < 4 {
                limbs[i] |= self.limbs[i + words + 1] << (64 - bits);
            }
            i += 1;
        }
        U256 { limbs }
    }

    /// A right shift that copies the sign bit.
    pub fn sar(&self, amount: usize) -> U256 {
        if !self.is_negative() {
            return self.shr(amount);
        }
        if amount >= 256 {
            return MAX;
        }
        self.not().shr(amount).not()
    }

    pub fn and(&self, other: &U256) -> U256 {
        let (a, b) = (&self.limbs, &other.limbs);
        U256 {
            limbs: [a[0] & b[0], a[1] & b[1], a[2] & b[2], a[3] & b[3]],
        }
    }

    pub fn or(&self, other: &U256) -> U256 {
        let (a, b) = (&self.limbs, &other.limbs);
        U256 {
            limbs: [a[0] | b[0], a[1] | b[1], a[2] | b[2], a[3] | b[3]],
        }
    }

    pub fn xor(&self, other: &U256) -> U256 {
        let (a, b) = (&self.limbs, &other.limbs);
        U256 {
            limbs: [a[0] ^ b[0], a[1] ^ b[1], a[2] ^ b[2], a[3] ^ b[3]],
        }
    }

    pub fn not(&self) -> U256 {
        let a = &self.limbs;
        U256 {
            limbs: [!a[0], !a[1], !a[2], !a[3]],
        }
    }
}

fn low_half(wide: &[u64; 8]) -> U256 {
    U256 {
        limbs: [wide[0], wide[1], wide[2], wide[3]],
    }
}

/// The low four limbs of a number of any length.
pub fn from_limbs(limbs: &[u64]) -> U256 {
    let mut out = [0u64; 4];
    let mut i = 0;
    while i < 4 && i < limbs.len() {
        out[i] = limbs[i];
        i += 1;
    }
    U256 { limbs: out }
}
