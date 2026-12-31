use super::*;
use std::fs;

fn collision(last: u8) -> Hash {
    let mut name = [0; 32];
    name[..8].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    name[31] = last;
    name
}

#[test]
fn tail_scan_crosses_windows_and_stops_at_the_committed_end() {
    let mut file = vec![0; 512];
    // The first and fourth records are copies. The second has the same
    // index key but a different full name. The fifth is uncommitted.
    let mut expected = Vec::new();
    for (start, size, name) in [
        (16, 0u32, collision(0)),
        (64, 13, collision(1)),
        (128, 117, [255; 32]),
        (288, 0, collision(0)),
        (336, 79, hash(4)),
    ] {
        file[start..start + 4].copy_from_slice(&size.to_le_bytes());
        file[start + 4..start + PREFIX].copy_from_slice(&name);
        if start < 336 {
            let key = if start == 128 {
                u64::MAX
            } else {
                0x0102_0304_0506_0708
            };
            expected.push(Slot {
                key,
                place: ((start as u64 / 16) << 24) | size as u64,
            });
        }
    }
    let read = |from: u64, size: usize| {
        let from = from as usize;
        assert!(from + size <= 336);
        Ok(file[from..from + size].to_vec())
    };
    for window in [36, 47, 48, 49, 64, 96, 128, 256, READ_SIZE] {
        let mut at = STEP;
        let mut got = Vec::new();
        let count = scan_pieces(&mut at, 336, Some(&mut got), None, window, read).unwrap();
        assert_eq!((count, at), (4, 336));
        assert_eq!(got, expected);
        at = STEP;
        assert_eq!(
            scan_pieces(&mut at, 336, None, None, window, read).unwrap(),
            count
        );
        assert_eq!(at, 336);
    }
    let mut at = 336;
    assert_eq!(
        scan_pieces(&mut at, 336, None, None, 64, |_, _| panic!()).unwrap(),
        0
    );
    assert!(scan_pieces(&mut at, STEP, None, None, 64, |_, _| panic!()).is_err());
}

#[test]
fn a_failed_tail_step_keeps_the_first_bad_cursor_and_the_good_slots() {
    for prefix in [vec![0; 35], vec![0; 37], vec![255; 36]] {
        let mut at = STEP;
        let mut slots = Vec::new();
        assert!(!layout::scan_one(&mut at, 64, &prefix, true, &mut slots));
        assert_eq!(at, STEP);
        assert!(slots.is_empty());
    }
    for (end, size) in [(80, 0u32), (112, 13), (112, 1 << 24)] {
        let mut at = STEP;
        let mut slots = Vec::new();
        let result = scan_pieces(&mut at, end, Some(&mut slots), None, 48, |from, n| {
            let mut data = vec![0; n];
            if from == 64 {
                data[..4].copy_from_slice(&size.to_le_bytes());
            }
            Ok(data)
        });
        assert_eq!(result.unwrap_err().kind(), ErrorKind::InvalidData);
        assert_eq!(at, 64);
        assert_eq!(slots.len(), 1);
        assert_eq!(slots[0].start(), STEP);
    }
    for kind in [ErrorKind::Other, ErrorKind::UnexpectedEof] {
        let mut at = STEP;
        let mut slots = Vec::new();
        let result = scan_pieces(&mut at, 112, Some(&mut slots), None, 48, |from, n| {
            if from == STEP {
                Ok(vec![0; n])
            } else if kind == ErrorKind::Other {
                Err(Error::from(kind))
            } else {
                Ok(vec![0; n - 1])
            }
        });
        assert_eq!(result.unwrap_err().kind(), kind);
        assert_eq!((at, slots.len()), (64, 1));
    }
}

#[test]
fn restart_rebuilds_only_the_tail_and_can_keep_writing() {
    let dir = folder("rebuild-tail");
    let (mut disk, _) = Disk::open(&dir).unwrap();
    disk.add(&hash(1), b"indexed").unwrap();
    disk.commit(b"first").unwrap();
    disk.settle().unwrap();
    let merged = disk.summary.end;
    let a = collision(0);
    let b = collision(1);
    let mut expected = Vec::new();
    for (name, value) in [(a, b"a"), (hash(2), b"b"), (b, b"c")] {
        let place = disk.add(&name, value).unwrap();
        expected.push(near_slot(&name, place));
    }
    let copy = disk.add_again(&a, b"a").unwrap();
    expected.push(near_slot(&a, copy));
    expected.sort();
    disk.commit(&[2; 32]).unwrap();
    let end = disk.summary.end;
    disk.add(&hash(3), b"not committed").unwrap();
    disk.flush().unwrap();
    drop(disk);

    let (mut disk, label) = Disk::open(&dir).unwrap();
    assert_eq!(label.unwrap(), [2; 32]);
    assert_eq!(disk.summary.merged, merged);
    assert_eq!(size_of(&disk.pieces).unwrap(), end);
    assert_eq!(disk.recent.count, expected.len());
    assert_eq!(disk.recent.lists[0].as_slice(), expected.as_slice());
    assert_eq!(disk.get(&hash(1)).unwrap().unwrap(), b"indexed");
    assert_eq!(disk.get(&hash(3)).unwrap(), None);
    assert_eq!(disk.get_near(&b, copy).unwrap().unwrap(), b"c");
    disk.add(&hash(4), b"after").unwrap();
    disk.commit(&[3; 32]).unwrap();
    drop(disk);
    // The read-only checker must recover the same physical tail.
    let (_, index) = inspect_with_index(&dir, true).unwrap();
    let index = index.unwrap();
    assert_eq!(index.pending, 5);
    let at = index.locate(&b, copy).unwrap().unwrap();
    assert_eq!(index.piece(at).unwrap().bytes, b"c");
    assert_eq!(index.find(&hash(3)).unwrap(), None);
    drop(index);
    let (disk, label) = Disk::open(&dir).unwrap();
    assert_eq!(label.unwrap(), [3; 32]);
    assert_eq!(disk.get(&a).unwrap().unwrap(), b"a");
    assert_eq!(disk.get(&b).unwrap().unwrap(), b"c");
    assert_eq!(disk.get(&hash(3)).unwrap(), None);
    assert_eq!(disk.get(&hash(4)).unwrap().unwrap(), b"after");
    drop(disk);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_bad_second_prefix_prevents_both_cleanup_and_truncation() {
    let dir = folder("bad-second-prefix");
    let (mut disk, _) = Disk::open(&dir).unwrap();
    disk.add(&hash(1), b"valid").unwrap();
    let bad = disk.end;
    disk.add(&hash(2), b"short").unwrap();
    disk.commit(b"saved").unwrap();
    disk.add(&hash(3), b"uncommitted").unwrap();
    disk.flush().unwrap();
    write_at(&disk.pieces, bad, &13u32.to_le_bytes()).unwrap();
    let path = disk.path();
    drop(disk);
    let before = fs::read(&path).unwrap();
    let other = format!("{dir}/pieces-77");
    fs::write(&other, b"old").unwrap();
    assert!(Disk::open(&dir).is_err());
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(fs::read(&other).unwrap(), b"old");
    fs::remove_dir_all(dir).unwrap();
}
