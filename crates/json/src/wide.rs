// The long strings of a payload, 32 or 64 bytes at a time. Rattle's builds have vectors
// (BUILD.bazel). Without them, these do nothing, and the callers do all of it a byte at a time.

#[cfg(feature = "simd")]
use std::simd::prelude::*;

/// What digits stand for. All that isn't a digit gets more than 15. This is by Wojciech Muła and
/// Geoff Langdale: http://0x80.pl/notesen/2022-01-17-validating-hex-parse.html
#[cfg(feature = "simd")]
#[inline(always)]
fn values(digits: u8x32) -> u8x32 {
    let all = |byte: u8| u8x32::splat(byte);
    let numbers = (digits + all(0xff - b'9')).saturating_sub(all(6)) - all(0xf0);
    // Capital letters differ from the others in one bit.
    let letters = ((digits & all(0xdf)) - all(b'A')).saturating_add(all(10));
    numbers.simd_min(letters)
}

/// Puts the bytes for as many pairs of digits as it can into `out`, and gives the rest. Nothing if
/// something isn't a digit.
#[cfg(feature = "simd")]
pub(crate) fn read<'a>(digits: &'a [u8], out: &mut Vec<u8>) -> Option<&'a [u8]> {
    let (chunks, rest) = digits.as_chunks::<64>();
    let mut any = u8x32::splat(0);
    for chunk in chunks {
        let (halves, _) = chunk.as_chunks::<32>();
        let first = values(u8x32::from_array(halves[0]));
        let second = values(u8x32::from_array(halves[1]));
        any |= first | second;
        let (mut high, low) = first.deinterleave(second);
        for _ in 0..4 {
            high += high;
        }
        out.extend_from_slice(&(high | low).to_array());
    }
    match any.simd_gt(u8x32::splat(15)).any() {
        true => None,
        false => Some(rest),
    }
}

/// Puts the digits of as many bytes as it can into `out`, and gives the rest.
#[cfg(feature = "simd")]
pub(crate) fn write<'a>(bytes: &'a [u8], out: &mut Vec<u8>) -> &'a [u8] {
    let all = |byte: u8| u8x32::splat(byte);
    let digits = |values: u8x32| {
        let more = values.simd_gt(all(9)).select(all(b'a' - b'0' - 10), all(0));
        values + all(b'0') + more
    };
    let (chunks, rest) = bytes.as_chunks::<32>();
    for chunk in chunks {
        let bytes = u8x32::from_array(*chunk);
        let (first, second) = digits(bytes >> all(4)).interleave(digits(bytes & all(15)));
        out.extend_from_slice(&first.to_array());
        out.extend_from_slice(&second.to_array());
    }
    rest
}

/// How many bytes at the start of some text belong to a string as they are, or a few less.
#[cfg(feature = "simd")]
pub(crate) fn plain(text: &[u8]) -> usize {
    let all = |byte: u8| u8x32::splat(byte);
    let (chunks, _) = text.as_chunks::<32>();
    let mut at = 0;
    for chunk in chunks {
        let bytes = u8x32::from_array(*chunk);
        let ends = bytes.simd_eq(all(b'"')) | bytes.simd_eq(all(b'\\'));
        let ends = (ends | bytes.simd_lt(all(0x20))).to_bitmask();
        if ends != 0 {
            return at + ends.trailing_zeros() as usize;
        }
        at += 32;
    }
    at
}

#[cfg(not(feature = "simd"))]
pub(crate) fn read<'a>(digits: &'a [u8], _: &mut Vec<u8>) -> Option<&'a [u8]> {
    Some(digits)
}

#[cfg(not(feature = "simd"))]
pub(crate) fn write<'a>(bytes: &'a [u8], _: &mut Vec<u8>) -> &'a [u8] {
    bytes
}

#[cfg(not(feature = "simd"))]
pub(crate) fn plain(_: &[u8]) -> usize {
    0
}
