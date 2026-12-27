// Where code can jump to: each JUMPDEST that isn't part of what a PUSH pushes. Anyone can
// make this take long with much new code, so it goes over 64 bytes at once.

/// How many bytes one word has a bit for.
const WINDOW: usize = 64;

/// A bit for each of eight bytes that is zero, for the first one the lowest.
fn zeros(bytes: u64) -> u64 {
    const LOW_BITS: u64 = 0x7f7f_7f7f_7f7f_7f7f;
    // No sum reaches the next byte. The top bit stays clear just for a zero.
    let top_bits = !(((bytes & LOW_BITS) + LOW_BITS) | bytes | LOW_BITS);
    // Gathers them in the top byte.
    (top_bits >> 7).wrapping_mul(0x0102_0408_1020_4080) >> 56
}

/// One bit for each byte of some code, set at the valid destinations. Also how far from
/// each 256th byte the first instruction starts, since a PUSH may reach over it.
pub fn destinations(code: &[u8]) -> (Vec<u64>, Vec<u8>) {
    let mut out = Vec::with_capacity(code.len().div_ceil(WINDOW));
    let mut firsts = Vec::with_capacity(code.len().div_ceil(4 * WINDOW));
    // How many bytes at the start of a window belong to the last PUSH before it.
    let mut taken = 0;
    for part in code.chunks(WINDOW) {
        let mut window = [0u8; WINDOW];
        window[..part.len()].copy_from_slice(part);
        let mut found = 0u64;
        let mut pushes = 0u64;
        let mut i = 0;
        while i < WINDOW {
            let mut eight = [0u8; 8];
            eight.copy_from_slice(&window[i..i + 8]);
            let eight = u64::from_le_bytes(eight);
            found |= zeros(eight ^ 0x5b5b_5b5b_5b5b_5b5b) << i;
            // PUSH1 is 0x60, and PUSH32 is 0x7f.
            pushes |= zeros(eight & 0xe0e0_e0e0_e0e0_e0e0 ^ 0x6060_6060_6060_6060) << i;
            i += 8;
        }
        if out.len() % 4 == 0 {
            firsts.push(taken as u8);
        }
        // The bytes that instructions can be at, as far as it is known.
        let mut free = u64::MAX << taken;
        taken = 0;
        pushes &= free;
        while pushes != 0 {
            let at = pushes.trailing_zeros() as usize;
            let next = at + 1 + (window[at] as usize - 0x5f);
            let before = (1u64 << at << 1).wrapping_sub(1);
            if next >= WINDOW {
                free &= before;
                taken = next - WINDOW;
                break;
            }
            let after = u64::MAX << next;
            free &= before | after;
            pushes &= after;
        }
        out.push(found & free);
    }
    (out, firsts)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The same, one instruction after another.
    fn slowly(code: &[u8]) -> (Vec<u64>, Vec<u8>) {
        let mut out = vec![0u64; code.len().div_ceil(WINDOW)];
        let mut firsts = Vec::new();
        let mut at = 0;
        while at < code.len() {
            if at / 256 >= firsts.len() {
                firsts.push((at % 256) as u8);
            }
            if code[at] == 0x5b {
                out[at / WINDOW] |= 1 << (at % WINDOW);
            } else if code[at] >= 0x60 && code[at] <= 0x7f {
                at += code[at] as usize - 0x5f;
            }
            at += 1;
        }
        // The last PUSH may take all that is left.
        if firsts.len() < code.len().div_ceil(256) {
            firsts.push((at % 256) as u8);
        }
        (out, firsts)
    }

    #[test]
    fn finds_the_same_as_one_by_one() {
        let mut seed = 5u64;
        for run in 0..40_000 {
            let mut code = Vec::new();
            for _ in 0..run % 300 {
                seed = seed.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(11);
                let byte = (seed >> 56) as u8;
                code.push(match (run % 4, seed >> 40 & 7) {
                    (0, _) => byte,
                    (_, 0 | 1) => 0x5b,
                    (1, _) => 0x60 | byte & 0x1f,
                    (2, 2) => 0x60 | byte & 0x1f,
                    (3, 2 | 3) => 0x60,
                    (_, 4) => [0x5a, 0x5c, 0x5f, 0x80, 0xdb, 0xe0][byte as usize % 6],
                    _ => byte,
                });
            }
            assert_eq!(destinations(&code), slowly(&code), "{code:x?}");
        }
    }
}
