use disk::record_end;

#[test]
fn extras_are_two_optional_arrays() {
    for n in [0, 1, 2, 9, 1u64 << 30] {
        for width in [0, 20, 32, 52] {
            assert!(disk::extras_fit(n, n * width));
            assert!(!disk::extras_fit(n, n * width + 1));
        }
    }
    assert!(!disk::extras_fit((1 << 30) + 1, 0));
    assert!(!disk::extras_fit(u64::MAX, 0));
}

#[test]
fn ranges_do_not_wrap_or_skip() {
    assert_eq!(record_end(8, 8, 9, 10, 11, 38), Some(38));
    assert_eq!(record_end(8, 8, 9, 10, 11, 37), None);
    assert_eq!(record_end(8, 7, 9, 10, 11, 38), None);
    assert_eq!(
        record_end(u64::MAX, u64::MAX, 0, 0, 0, u64::MAX),
        Some(u64::MAX)
    );
    for (a, b, c) in [(u64::MAX, 1, 0), (0, u64::MAX, 1), (1, 1, u64::MAX)] {
        assert_eq!(record_end(0, 0, a, b, c, u64::MAX), None);
    }
}

#[test]
fn a_failed_hint_read_is_not_a_cache_miss() {
    let dir = std::env::temp_dir().join(format!("eth-rattle-hint-read-{}", std::process::id()));
    let path = dir.to_str().unwrap();
    let (mut writer, _) = disk::Disk::open(path).unwrap();
    let hash = [9; 32];
    let place = writer.add(&hash, b"example").unwrap();
    writer.commit(&[4; 32]).unwrap();
    drop(writer);
    let (_, index) = disk::inspect_with_index(path, true).unwrap();
    let index = index.unwrap();
    assert_eq!(index.hinted(&hash, place).unwrap(), Some(16));
    // Simulate a short read after the framing pass in this fixture only.
    let head = std::fs::read(dir.join("head")).unwrap();
    let id = u64::from_le_bytes(head[8..16].try_into().unwrap());
    std::fs::write(dir.join(format!("pieces-{id}")), [0; 17]).unwrap();
    assert!(index.hinted(&hash, place).is_err());
    assert!(index.find(&hash).is_err());
    std::fs::remove_dir_all(dir).unwrap();
}
