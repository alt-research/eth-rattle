use super::*;
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};

fn name(short: u64, suffix: u64) -> Hash {
    let mut bytes = [0; 32];
    bytes[..8].copy_from_slice(&short.to_be_bytes());
    bytes[24..].copy_from_slice(&suffix.to_be_bytes());
    bytes
}

#[test]
fn index_lower_bound_never_skips_an_equal_key() {
    let dir = folder("index-bound");
    fs::create_dir_all(&dir).unwrap();
    let mut slots = Vec::new();
    for (i, key) in [0, 0, 3, 3, 3, 9, u64::MAX, u64::MAX]
        .into_iter()
        .enumerate()
    {
        slots.push(Slot {
            key,
            place: i as u64 + 1,
        });
    }
    for end in 0..=slots.len() {
        let list = &slots[..end];
        let run = Run::new(format!("{dir}/run-{end}"), list).unwrap();
        for key in [0, 1, 2, 3, 4, 8, 9, 10, u64::MAX - 1, u64::MAX] {
            let expected = list.iter().position(|s| s.key >= key).unwrap_or(end);
            assert_eq!(first_at(list, key), expected);
            assert_eq!(run.first_at(key).unwrap(), expected as u64);
        }
    }
    fs::remove_dir_all(dir).unwrap();
}

/// Force two overflows from the final bucket, including a non-power-of-two
/// table. All the colliding entries have the same length and short key.
#[test]
fn index_wraps_and_checks_the_full_name_in_both_readers() {
    for buckets in [64, 768] {
        let dir = folder(&format!("index-wrap-{buckets}"));
        let (mut disk, _) = Disk::open(&dir).unwrap();
        let zero = name(0, 1);
        disk.add(&zero, b"zero").unwrap();
        let count = 2 * SLOTS as u64 + 3;
        let mut places = Vec::new();
        for i in 0..count {
            let place = disk.add(&name(u64::MAX, i), &i.to_be_bytes()).unwrap();
            places.push(place);
        }
        disk.commit(&[1; 32]).unwrap();
        // Use the production table builder with a known legal width.
        let mut merge = disk.merge();
        merge.new.1 = buckets;
        merge.run().unwrap();
        drop(disk.end_merge(merge, Ok(())).unwrap());
        drop(disk);
        let (disk, _) = Disk::open(&dir).unwrap();
        assert_eq!(disk.table.bucket_of(u64::MAX), buckets - 1);
        let view = disk.view();
        let index = deep(&dir).unwrap();
        assert_eq!(disk.get(&zero).unwrap().unwrap(), b"zero");
        assert_eq!(index.find(&zero).unwrap(), Some(STEP));
        for i in [0, 255, 256, 510, 511, count - 1] {
            let wanted = name(u64::MAX, i);
            let correct = places[i as usize];
            let other = places[(i as usize + 1) % places.len()];
            for hint in [0, other, correct ^ 1, u64::MAX] {
                assert_eq!(
                    disk.get_near(&wanted, hint).unwrap().unwrap(),
                    i.to_be_bytes()
                );
                let got = view.find_near(&wanted, hint).unwrap().unwrap();
                assert_eq!(got.near(), correct);
                assert_eq!(index.locate(&wanted, hint).unwrap(), Some(got.0.start()));
            }
        }
        let absent = name(u64::MAX, count);
        assert_eq!(disk.get_near(&absent, places[0]).unwrap(), None);
        assert!(!disk.has(&absent).unwrap());
        assert_eq!(index.locate(&absent, places[0]).unwrap(), None);
        drop((index, view, disk));
        fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn index_stops_on_empty_place_or_read_error_and_caps_a_full_ring() {
    let dir = folder("index-end");
    fs::create_dir_all(&dir).unwrap();
    let table = Table::new(&table_path(&dir, 1), FIRST_BUCKETS).unwrap();
    let mut bytes = vec![0; BUCKET_SIZE];
    let count = AtomicUsize::new(0);
    let miss = |_: &Slot| {
        count.fetch_add(1, Ordering::Relaxed);
        Ok::<Option<u64>, Error>(None)
    };
    for i in 0..SLOTS {
        put_slot(&mut bytes, i, &Slot { key: 0, place: 1 });
    }
    for bucket in 0..table.buckets {
        table.write(bucket, &bytes).unwrap();
    }
    assert_eq!(table.look(0, miss, |e| e).unwrap(), None);
    assert_eq!(
        count.swap(0, Ordering::Relaxed),
        table.buckets as usize * SLOTS
    );
    put_slot(&mut bytes, 7, &Slot { key: 0, place: 0 });
    table.write(0, &bytes).unwrap();
    assert_eq!(table.look(0, miss, |e| e).unwrap(), None);
    assert_eq!(count.load(Ordering::Relaxed), 7);
    let fail = |_: &Slot| Err::<Option<u64>, _>(Error::from(ErrorKind::Other));
    assert_eq!(
        table.look(0, fail, |e| e).unwrap_err().kind(),
        ErrorKind::Other
    );
    table.file.set_len(1).unwrap();
    assert!(table.look(0, miss, |e| e).is_err());
    drop(table);
    fs::remove_dir_all(dir).unwrap();
}
