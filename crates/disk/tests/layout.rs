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
