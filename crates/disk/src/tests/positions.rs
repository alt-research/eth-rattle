use super::*;

const LIMIT: u64 = 1 << 44;

#[test]
fn writes_stop_before_the_first_unrepresentable_start() {
    let dir = folder("position-limit");
    let (mut disk, _) = Disk::open(&dir).unwrap();
    // Move the logical cursor only. Nothing is flushed at these offsets.
    for start in [LIMIT - 48, LIMIT - 16] {
        disk.end = start;
        let place = disk.add(&hash(1), b"abcdefgh").unwrap();
        assert_eq!(near_slot(&hash(1), place).start(), start);
        assert_eq!(disk.end, start + 48);
        assert_eq!(disk.get(&hash(1)).unwrap().unwrap(), b"abcdefgh");
        let end = disk.end;
        let pending = disk.buffer.clone();
        for again in [false, true] {
            let result = if again {
                disk.add_again(&hash(1), b"abcdefgh")
            } else {
                disk.add(&hash(2), b"abcdefgh")
            };
            assert!(result.is_err(), "accepted a record starting at {end}");
            assert_eq!(disk.end, end);
            assert_eq!(disk.buffer, pending);
            assert_eq!(disk.waiting(), 1);
            assert_eq!(disk.recall(&hash(1)), place);
        }
        disk.forget();
    }
    assert_eq!(size_of(&disk.pieces).unwrap(), STEP);
    drop(disk);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn restart_scan_rejects_wrapping_positions_before_indexing() {
    // Two minimum-sized records. Supply only the bytes at the logical
    // offset so the scanner needs neither a huge file nor a large disk.
    let read = |_: u64, n: usize| Ok(vec![0; n]);
    for start in [LIMIT - 48, LIMIT - 16] {
        let mut at = start;
        let mut slots = Vec::new();
        let result = scan_pieces(&mut at, start + 96, Some(&mut slots), None, READ_SIZE, read);
        assert_eq!(result.unwrap_err().kind(), ErrorKind::InvalidData);
        assert_eq!(at, start + 48);
        assert_eq!(slots.len(), 1);
        assert_eq!(slots[0].start(), start);
        assert_eq!(slots[0].size(), 0);
        // The first record alone is a legal committed tail, even if its
        // end is beyond the largest encodable start.
        at = start;
        assert_eq!(
            scan_pieces(&mut at, start + 48, None, None, READ_SIZE, read).unwrap(),
            1
        );
        assert_eq!(at, start + 48);
    }
    for start in [LIMIT, LIMIT + STEP] {
        let mut at = start;
        let result = scan_pieces(&mut at, start + 48, None, None, READ_SIZE, read);
        assert_eq!(result.unwrap_err().kind(), ErrorKind::InvalidData);
        assert_eq!(at, start);
    }
}

#[test]
fn positions_use_all_and_only_the_available_bits() {
    let last = LIMIT - STEP;
    let max = MAX_SIZE as u64;
    assert_eq!(layout::position(last, max), Some(u64::MAX));
    for at in [
        0,
        STEP - 1,
        STEP + 1,
        last + 1,
        LIMIT,
        LIMIT + STEP,
        u64::MAX,
    ] {
        assert_eq!(layout::position(at, 0), None);
    }
    for at in [STEP, last] {
        for size in [0, 1, max - 1, max] {
            let place = layout::position(at, size).unwrap();
            let slot = near_slot(&hash(1), place);
            assert_eq!(slot.start(), at);
            assert_eq!(slot.size() as u64, size);
            assert_eq!(layout::hint_start(place, at + 36 + size), Some(at));
            assert_eq!(layout::hint_start(place, at + 35 + size), None);
        }
        assert_eq!(layout::position(at, max + 1), None);
        assert_eq!(layout::position(at, u64::MAX), None);
    }
}
