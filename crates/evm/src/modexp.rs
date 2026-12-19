// The precompiled contract for modular exponentiation.

use u256::{U256, bit_len, div_rem, mul_limbs};

use crate::env::Fork;
use crate::{Halt, precompiles::padded};

/// EIP-7823 bounds each length by this, since Osaka.
const LENGTH_LIMIT: u64 = 1024;

/// The number of steps that the price is for, where `head` is the first 32
/// bytes of the exponent.
fn iterations(length: u64, head: &U256, per_byte: u128) -> u128 {
    let mut count = head.bits() as u128;
    count = count.saturating_sub(1);
    if length > 32 {
        count += per_byte * (length as u128 - 32);
    }
    if count == 0 { 1 } else { count }
}

/// How much work a product of numbers of this many bytes is, in EIP-198.
fn old_complexity(size: u128) -> u128 {
    if size <= 64 {
        size * size
    } else if size <= 1024 {
        size * size / 4 + 96 * size - 3072
    } else {
        // A size may have 64 bits.
        (size * size / 16)
            .saturating_add(480 * size)
            .saturating_sub(199_680)
    }
}

fn price(fork: Fork, base: u64, exponent: u64, modulus: u64, head: &U256) -> u64 {
    let longest = if base > modulus { base } else { modulus };
    let words = (longest as u128).div_ceil(8);
    let cost = if fork < Fork::Berlin {
        // EIP-198.
        let steps = iterations(exponent, head, 8);
        old_complexity(longest as u128).saturating_mul(steps) / 20
    } else if fork < Fork::Osaka {
        // EIP-2565.
        let steps = iterations(exponent, head, 8);
        let cost = words.saturating_mul(words).saturating_mul(steps) / 3;
        if cost < 200 { 200 } else { cost }
    } else {
        // EIP-7883.
        let steps = iterations(exponent, head, 16);
        let each = if longest > 32 { 2 * words * words } else { 16 };
        let cost = each * steps;
        if cost < 500 { 500 } else { cost }
    };
    if cost > u64::MAX as u128 {
        u64::MAX
    } else {
        cost as u64
    }
}

/// Reads a big-endian number.
fn to_limbs(bytes: &[u8]) -> Vec<u64> {
    let mut limbs = vec![0u64; bytes.len().div_ceil(8)];
    let mut i = 0;
    while i < bytes.len() {
        limbs[i / 8] |= (bytes[bytes.len() - 1 - i] as u64) << (8 * (i % 8));
        i += 1;
    }
    limbs
}

fn power(base: &[u64], exponent: &[u64], modulus: &[u64]) -> Vec<u64> {
    let base = div_rem(base, modulus).1;
    let mut result = div_rem(&[1], modulus).1;
    let mut i = bit_len(exponent);
    while i > 0 {
        i -= 1;
        result = div_rem(&mul_limbs(&result, &result), modulus).1;
        if (exponent[i / 64] >> (i % 64)) & 1 == 1 {
            result = div_rem(&mul_limbs(&result, &base), modulus).1;
        }
    }
    result
}

pub fn modexp(fork: Fork, input: &[u8], gas: u64) -> Result<(u64, Vec<u8>), Halt> {
    let header = padded(input, 0, 96);
    let base_length = U256::from_be_slice(&header[..32]).saturating_u64();
    let exponent_length = U256::from_be_slice(&header[32..64]).saturating_u64();
    let modulus_length = U256::from_be_slice(&header[64..]).saturating_u64();
    if fork >= Fork::Osaka
        && (base_length > LENGTH_LIMIT
            || exponent_length > LENGTH_LIMIT
            || modulus_length > LENGTH_LIMIT)
    {
        return Err(Halt);
    }
    let exponent_start = base_length.saturating_add(96);
    let head_length = if exponent_length < 32 {
        exponent_length
    } else {
        32
    };
    let head = U256::from_be_slice(&padded(input, exponent_start, head_length as usize));
    let cost = price(fork, base_length, exponent_length, modulus_length, &head);
    if gas < cost {
        return Err(Halt);
    }
    let gas = gas - cost;
    if base_length == 0 && modulus_length == 0 {
        return Ok((gas, Vec::new()));
    }
    // The gas has bounded all three lengths, unless the exponent's doesn't
    // matter since the others are zero.
    let base = to_limbs(&padded(input, 96, base_length as usize));
    let exponent = to_limbs(&padded(input, exponent_start, exponent_length as usize));
    let modulus_start = exponent_start + exponent_length;
    let modulus = to_limbs(&padded(input, modulus_start, modulus_length as usize));
    let mut out = vec![0u8; modulus_length as usize];
    if bit_len(&modulus) == 0 {
        return Ok((gas, out));
    }
    let result = power(&base, &exponent, &modulus);
    let mut i = 0;
    while i < out.len() && i / 8 < result.len() {
        let at = out.len() - 1 - i;
        out[at] = (result[i / 8] >> (8 * (i % 8))) as u8;
        i += 1;
    }
    Ok((gas, out))
}
