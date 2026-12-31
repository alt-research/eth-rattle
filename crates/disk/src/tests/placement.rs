use super::*;
use std::fs;

// A gap in a bucket must not let the next item clobber a live slot.
// Exercise both single-bucket I/O and a whole batch.
#[test]
fn placement_refuses_to_overwrite_after_a_gap() {
    for wide in [false, true] {
        let dir = folder(if wide { "gap-wide" } else { "gap-narrow" });
        fs::create_dir_all(&dir).unwrap();
        let path = table_path(&dir, 0);
        let table = Table::new(&path, FIRST_BUCKETS).unwrap();
        let mut bytes = vec![0; BUCKET_SIZE];
        put_slot(&mut bytes, 1, &Slot { key: 0, place: 17 });
        table.write(0, &bytes).unwrap();
        let before = fs::read(&path).unwrap();
        let mut entries = vec![Slot { key: 0, place: 1 }, Slot { key: 0, place: 2 }];
        if !wide {
            entries.push(Slot {
                key: u64::MAX,
                place: 3,
            });
        }
        assert_eq!(
            table.add(&entries).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
        assert_eq!(fs::read(&path).unwrap(), before);
        fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn placement_changes_only_the_selected_cell() {
    let mut bucket = vec![0x53; BUCKET_SIZE];
    for i in 0..SLOTS {
        // A leftover key without a position is free, even if nonzero.
        put_slot(
            &mut bucket,
            i,
            &Slot {
                key: u64::MAX,
                place: 0,
            },
        );
    }
    for i in (0..SLOTS).rev() {
        let slot = Slot {
            key: 0,
            place: u64::MAX - i as u64,
        };
        let mut expected = bucket.clone();
        let at = i * SLOT_SIZE;
        expected[at..at + 8].fill(0);
        expected[at + 8..at + 16].copy_from_slice(&slot.place.to_le_bytes());
        install(&mut bucket, i, &slot).unwrap();
        assert_eq!(bucket, expected);
        assert_eq!(slot_at(&bucket, i), slot);
        let other = Slot { key: 7, place: 9 };
        assert!(install(&mut bucket, i, &other).is_err());
        assert_eq!(bucket, expected);
    }
}

#[test]
fn placement_rejects_bad_destinations_without_any_write() {
    let mut bucket = vec![0; BUCKET_SIZE];
    let saved = bucket.clone();
    let record = Slot { key: 7, place: 16 };
    for i in [SLOTS, usize::MAX] {
        assert!(install(&mut bucket, i, &record).is_err());
    }
    assert!(install(&mut bucket, 0, &Slot { key: 7, place: 0 }).is_err());
    assert!(install(&mut bucket[..BUCKET_SIZE - 1], 0, &record).is_err());
    assert!(install(&mut bucket[..0], 0, &record).is_err());
    assert_eq!(bucket, saved);
}

#[test]
fn placement_wraps_without_replacing_prior_batches_or_a_full_table() {
    let dir = folder("place-ring");
    fs::create_dir_all(&dir).unwrap();
    let path = table_path(&dir, 0);
    let table = Table::new(&path, FIRST_BUCKETS).unwrap();
    let mut full = vec![0; BUCKET_SIZE];
    for i in 0..SLOTS {
        put_slot(
            &mut full,
            i,
            &Slot {
                key: u64::MAX,
                place: i as u64 + 1,
            },
        );
    }
    for i in 0..FIRST_BUCKETS {
        table.write(i, &full).unwrap();
    }
    let mut partial = full.clone();
    put_slot(&mut partial, SLOTS - 1, &Slot { key: 0, place: 0 });
    table.write(0, &partial).unwrap();
    let last = Slot {
        key: u64::MAX,
        place: u64::MAX,
    };
    table.add(&[last]).unwrap();
    put_slot(&mut partial, SLOTS - 1, &last);
    let before = fs::read(&path).unwrap();
    assert_eq!(&before[..BUCKET_SIZE], &partial);
    for block in before[BUCKET_SIZE..].chunks_exact(BUCKET_SIZE) {
        assert_eq!(block, full.as_slice());
    }
    assert_eq!(
        table.add(&[last]).unwrap_err().kind(),
        ErrorKind::InvalidData
    );
    assert_eq!(fs::read(&path).unwrap(), before);
    fs::remove_dir_all(dir).unwrap();
}
