// Snappy's format for a block of data, as its format description has it.

/// Why some bytes aren't such a block.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BadBlock;

/// The least length of a copy that takes less room than its bytes.
const LEAST_COPY: usize = 4;
const TABLE_BITS: u32 = 14;
/// The longest way back that a copy here goes.
const MOST_BACK: usize = (1 << 16) - 1;

/// The length of the data, and how many bytes that took.
fn read_length(block: &[u8]) -> Result<(usize, usize), BadBlock> {
    let mut length = 0u64;
    let mut i = 0;
    while i < 5 && i < block.len() {
        length |= ((block[i] & 0x7f) as u64) << (7 * i);
        i += 1;
        if block[i - 1] < 0x80 {
            return if length <= u32::MAX as u64 {
                Ok((length as usize, i))
            } else {
                Err(BadBlock)
            };
        }
    }
    Err(BadBlock)
}

/// A little-endian number of so many bytes.
fn read_number(block: &[u8], at: usize, size: usize) -> Result<usize, BadBlock> {
    if at + size > block.len() {
        return Err(BadBlock);
    }
    let mut out = 0;
    let mut i = 0;
    while i < size {
        out |= (block[at + i] as usize) << (8 * i);
        i += 1;
    }
    Ok(out)
}

/// The data of a block, unless it has more than `most` bytes.
pub fn expand(block: &[u8], most: usize) -> Result<Vec<u8>, BadBlock> {
    let (length, mut at) = read_length(block)?;
    if length > most {
        return Err(BadBlock);
    }
    let mut out = Vec::with_capacity(length);
    while at < block.len() {
        let tag = block[at];
        at += 1;
        if tag & 3 == 0 {
            let mut size = (tag >> 2) as usize;
            if size >= 60 {
                let extra = size - 59;
                size = read_number(block, at, extra)?;
                at += extra;
            }
            size += 1;
            if size > block.len() - at || size > length - out.len() {
                return Err(BadBlock);
            }
            out.extend_from_slice(&block[at..at + size]);
            at += size;
            continue;
        }
        let (size, back) = match tag & 3 {
            1 => {
                let low = read_number(block, at, 1)?;
                at += 1;
                (
                    4 + (tag >> 2 & 7) as usize,
                    ((tag >> 5) as usize) << 8 | low,
                )
            }
            kind => {
                let width = if kind == 2 { 2 } else { 4 };
                let back = read_number(block, at, width)?;
                at += width;
                (1 + (tag >> 2) as usize, back)
            }
        };
        if back == 0 || back > out.len() || size > length - out.len() {
            return Err(BadBlock);
        }
        // What is copied may be part of the copy.
        let start = out.len() - back;
        let mut i = 0;
        while i < size {
            let byte = out[start + i];
            out.push(byte);
            i += 1;
        }
    }
    if out.len() == length {
        Ok(out)
    } else {
        Err(BadBlock)
    }
}

fn put_literal(out: &mut Vec<u8>, bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }
    let size = bytes.len() - 1;
    if size < 60 {
        out.push((size as u8) << 2);
    } else {
        let mut width = 1;
        while width < 4 && size >> (8 * width) != 0 {
            width += 1;
        }
        out.push((59 + width as u8) << 2);
        out.extend_from_slice(&(size as u32).to_le_bytes()[..width]);
    }
    out.extend_from_slice(bytes);
}

fn put_copy(out: &mut Vec<u8>, back: usize, size: usize) {
    let mut left = size;
    while left > 0 {
        let part = if left > 64 { 64 } else { left };
        out.push(((part - 1) as u8) << 2 | 2);
        out.extend_from_slice(&(back as u16).to_le_bytes());
        left -= part;
    }
}

fn word(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]])
}

/// Makes a block from data of less than 4 GiB.
pub fn shrink(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + data.len() / 60 + 10);
    let mut length = data.len();
    while length >= 0x80 {
        out.push(length as u8 | 0x80);
        length >>= 7;
    }
    out.push(length as u8);

    // For each hash of four bytes, the last place that had it, plus one.
    let mut places = vec![0u32; 1 << TABLE_BITS];
    let mut start = 0;
    let mut at = 0;
    while at + LEAST_COPY <= data.len() {
        let here = word(data, at);
        let slot = (here.wrapping_mul(0x1e35a7bd) >> (32 - TABLE_BITS)) as usize;
        let before = places[slot] as usize;
        places[slot] = at as u32 + 1;
        if before == 0 || at + 1 - before > MOST_BACK || word(data, before - 1) != here {
            at += 1;
            continue;
        }
        let before = before - 1;
        let mut size = LEAST_COPY;
        while at + size < data.len() && data[before + size] == data[at + size] {
            size += 1;
        }
        put_literal(&mut out, &data[start..at]);
        put_copy(&mut out, at - before, size);
        at += size;
        start = at;
    }
    put_literal(&mut out, &data[start..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn there_and_back() {
        let mut data = Vec::new();
        let mut random = 1u32;
        for i in 0..200_000u32 {
            random = random.wrapping_mul(0x41c64e6d).wrapping_add(12345);
            data.push(if i / 1000 % 3 == 0 {
                (random >> 24) as u8
            } else {
                (i / 100) as u8
            });
        }
        for size in [
            0, 1, 3, 4, 5, 59, 60, 61, 62, 256, 257, 5000, 70_000, 200_000,
        ] {
            let block = shrink(&data[..size]);
            assert_eq!(expand(&block, size).unwrap(), &data[..size]);
            if size > 0 {
                assert_eq!(expand(&block, size - 1), Err(BadBlock));
                assert_eq!(expand(&block[..block.len() - 1], size), Err(BadBlock));
            }
        }
        assert!(shrink(&data).len() < data.len() / 2);
    }

    /// Written by hand from the description of the format.
    #[test]
    fn known_blocks() {
        // "ab", and eight bytes from two back.
        assert_eq!(
            expand(&[10, 1 << 2, b'a', b'b', 4 << 2 | 1, 2], 10).unwrap(),
            b"ababababab"
        );
        // The same with the two longer kinds of copies.
        assert_eq!(
            expand(&[10, 4, b'a', b'b', 7 << 2 | 2, 2, 0], 10).unwrap(),
            b"ababababab"
        );
        assert_eq!(
            expand(&[10, 4, b'a', b'b', 7 << 2 | 3, 2, 0, 0, 0], 10).unwrap(),
            b"ababababab"
        );
        for bad in [
            &[][..],
            &[0x80],
            &[3, 4, b'a', b'b'],
            &[1, 4, b'a', b'b'],
            &[10, 4, b'a', b'b', 4 << 2 | 1, 3],
            &[10, 4, b'a', b'b', 4 << 2 | 1, 0],
            &[10, 4, b'a', b'b', 4 << 2 | 1],
            &[0xff, 0xff, 0xff, 0xff, 0xff, 1],
        ] {
            assert_eq!(expand(bad, 100), Err(BadBlock), "{bad:?}");
        }
    }
}
