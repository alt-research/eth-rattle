use super::*;

#[test]
fn boundaries_preserve_the_following_item() {
    for size in [0, 1, 2, 31, 32, 55, 56, 127, 128, 255, 256, 65535, 65536] {
        for byte in [0, 127, 128, 255] {
            let payload = vec![byte; size];
            for list in [false, true] {
                let mut encoded = Vec::new();
                if list {
                    put_list(&mut encoded, &payload);
                    assert_eq!(encoded.len(), size_of_list(size));
                } else {
                    put_bytes(&mut encoded, &payload);
                    assert_eq!(encoded.len(), size_of_bytes(&payload));
                }
                let end = encoded.len();
                assert!(first(&encoded[..end - 1]).is_none());
                encoded.extend_from_slice(&[0xc0, 0x80]);
                let (kind, body, item, tail) = first(&encoded).unwrap();
                assert_eq!(kind, list);
                assert_eq!(body, payload);
                assert_eq!(item, &encoded[..end]);
                assert_eq!(tail, &[0xc0, 0x80]);
                let mut cursor = Reader::new(&encoded);
                assert_eq!(cursor.raw(), Ok(item));
                assert_eq!(cursor.rest(), tail);
            }
        }
    }
}

#[test]
fn rejects_noncanonical_and_truncated_headers_without_advancing() {
    for bytes in [
        vec![],
        vec![0xc1],
        vec![0xb8],
        vec![0xb9, 1],
        vec![0xff, 1, 0],
    ] {
        let mut cursor = Reader::new(&bytes);
        assert_eq!(cursor.raw(), Err(RlpError::TooShort));
        assert_eq!(cursor.rest(), bytes);
        assert!(first(&bytes).is_none());
    }
    for bytes in [
        vec![0x81, 0x7f],
        vec![0xb8, 1, 1],
        vec![0xf8, 55],
        vec![0xf9, 0, 56],
        vec![0xb9, 0, 255],
    ] {
        let mut cursor = Reader::new(&bytes);
        assert_eq!(cursor.raw(), Err(RlpError::NotCanonical));
        assert_eq!(cursor.rest(), bytes);
        assert!(first(&bytes).is_none());
    }
}

#[test]
fn all_eight_long_lengths_are_big_endian() {
    for width in 1..=8 {
        let size = if width == 1 {
            56
        } else {
            1usize << (8 * (width - 1))
        };
        let mut bytes = Vec::new();
        start_list(&mut bytes, size);
        assert_eq!(bytes[0] as usize, 247 + width);
        assert_eq!(&bytes[1..], &size.to_be_bytes()[8 - width..]);
        assert_eq!(Reader::new(&bytes).raw(), Err(RlpError::TooShort));
    }
    let mut bytes = Vec::new();
    start_list(&mut bytes, usize::MAX);
    assert_eq!(bytes, vec![255; 9]);
    assert_eq!(Reader::new(&bytes).raw(), Err(RlpError::TooShort));
}
