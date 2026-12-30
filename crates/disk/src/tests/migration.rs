use super::*;
use std::fs;

fn name(i: u64) -> Hash {
    // Cross the middle cut exactly and put many records at both ends.
    let key = match i % 6 {
        0 => 0,
        1 => 1,
        2 => (1 << 63) - 1,
        3 => 1 << 63,
        _ => u64::MAX,
    };
    let mut bytes = [0; 32];
    bytes[..8].copy_from_slice(&u64::to_be_bytes(key));
    bytes[24..].copy_from_slice(&i.to_be_bytes());
    bytes
}

fn append(disk: &mut Disk, id: u64) -> Slot {
    let hash = name(id);
    let place = disk.add(&hash, &id.to_le_bytes()).unwrap();
    near_slot(&hash, place)
}

fn verify(disk: &Disk, ids: std::ops::Range<u64>) {
    for i in ids {
        assert_eq!(disk.get(&name(i)).unwrap().unwrap(), i.to_le_bytes());
    }
    assert_eq!(disk.get(&name(9999)).unwrap(), None);
}

fn contents(table: &Table) -> Vec<Slot> {
    let mut all = Vec::new();
    let mut bytes = vec![0; BUCKET_SIZE];
    for i in 0..table.buckets {
        table.read(i, &mut bytes).unwrap();
        for j in 0..used_slots(&bytes) {
            all.push(slot_at(&bytes, j));
        }
    }
    all.sort();
    all
}

fn install(disk: &mut Disk, mut merge: Merge, buckets: u64, parts: u64) -> Leftover {
    // Exercise the same multi-part transfer with a small fixture.
    merge.new.1 = buckets;
    merge.try_run(parts).unwrap();
    disk.end_merge(merge, Ok(())).unwrap()
}

#[test]
fn migration_fills_only_the_next_empty_slot() {
    let mut bytes = vec![0; BUCKET_SIZE];
    for i in 0..SLOTS {
        // Repeated zero keys, with the highest bit of each position set.
        let record = Slot {
            key: 0,
            place: u64::MAX - i as u64,
        };
        assert_eq!(used_slots(&bytes), i);
        put_slot(&mut bytes, i, &record);
        assert_eq!(slot_at(&bytes, i), record);
    }
    assert_eq!(used_slots(&bytes), SLOTS);
    for i in 0..SLOTS {
        assert_eq!(slot_at(&bytes, i).place, u64::MAX - i as u64);
    }
}

#[test]
fn migration_orders_and_keeps_exact_pairs_across_every_cut() {
    let mut all = Vec::new();
    for i in 0..48 {
        all.push(Slot {
            key: key_of(&name(i)),
            place: i % 9 + 1,
        });
    }
    let mut expected = all.clone();
    expected.sort();
    for cut in 0..=all.len() {
        let (a, b) = all.split_at_mut(cut);
        a.sort();
        b.sort();
        assert_eq!(merged(a, b), expected);
        all.reverse();
    }
    for parts in [1, 2, 3, 7, 33] {
        let mut list = expected.as_slice();
        for part in 1..=parts {
            let end = ((part as u128) << 64) / parts as u128;
            assert_eq!(layout::limit(part, parts), end);
            let (group, rest) = layout::split(list, end);
            assert!(group.iter().all(|s| (s.key as u128) < end));
            assert!(rest.iter().all(|s| (s.key as u128) >= end));
            list = rest;
        }
        assert!(list.is_empty());
    }
    for slot in expected {
        let mut bytes = [0; SLOT_SIZE];
        put_slot(&mut bytes, 0, &slot);
        assert_eq!(&bytes[..8], &slot.key.to_le_bytes());
        assert_eq!(&bytes[8..], &slot.place.to_le_bytes());
        assert_eq!(slot_at(&bytes, 0), slot);
    }
}

#[test]
fn migration_keeps_the_newer_tail_and_old_views() {
    let dir = folder("move-tail");
    let (mut disk, _) = Disk::open(&dir).unwrap();
    let mut expected: Vec<Slot> = (0..48).map(|i| append(&mut disk, i)).collect();
    verify(&disk, 0..48);
    assert_eq!(disk.view().get(&name(0)).unwrap(), None);
    disk.commit(&[1; 32]).unwrap();
    verify(&disk, 0..48);
    let first = disk.merge();
    drop(install(&mut disk, first, 768, 3));
    let old = disk.view();
    for i in 48..96 {
        expected.push(append(&mut disk, i));
    }
    verify(&disk, 0..96);
    disk.commit(&[2; 32]).unwrap();
    verify(&disk, 0..96);
    let merge = disk.merge();
    let bound = merge.end;
    let held = disk.view();
    verify(&disk, 0..96);
    let mut writer = disk.start_apart().unwrap();
    for i in 96..102 {
        append(&mut writer, i);
    }
    writer.commit(&[3; 32]).unwrap();
    disk.end_apart(Some(writer));
    let obsolete = install(&mut disk, merge, 64, 7);
    expected.sort();
    assert_eq!(contents(&disk.table), expected);
    assert_eq!(disk.summary.merged, bound);
    assert_eq!(disk.recent.count, 6);
    verify(&disk, 0..102);
    verify(&old.disk, 0..48);
    verify(&held.disk, 0..96);
    assert_eq!(old.get(&name(48)).unwrap(), None);
    assert_eq!(held.get(&name(96)).unwrap(), None);
    drop((old, held, obsolete, disk));

    let (mut disk, label) = Disk::open(&dir).unwrap();
    assert_eq!(label.unwrap(), [3; 32]);
    verify(&disk, 0..102);
    disk.settle().unwrap();
    drop(disk);
    verify(&Disk::open(&dir).unwrap().0, 0..102);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn migration_of_spilled_runs_preserves_reads_and_old_hints() {
    let dir = folder("move-runs");
    let (mut disk, _) = Disk::open(&dir).unwrap();
    let old: Vec<Slot> = (0..70).map(|i| append(&mut disk, i)).collect();
    disk.commit(&[1; 32]).unwrap();
    let reader = disk.view();
    let mut copy = disk.start_copy().unwrap();
    copy.least_merged = 2;
    let mut expected: Vec<Slot> = (0..70).rev().map(|i| append(&mut copy, i)).collect();
    assert_eq!(copy.runs.len(), 2);
    assert_eq!(copy.recent.count, 6);
    verify(&copy, 0..70);
    let merge = copy.merge();
    drop(install(&mut copy, merge, 768, 7));
    assert!(copy.runs.is_empty());
    expected.sort();
    assert_eq!(contents(&copy.table), expected);
    copy.finish(&[2; 32]).unwrap();
    let obsolete = disk.replace(copy).unwrap();
    for (i, slot) in old.iter().enumerate() {
        let id = i as u64;
        assert_eq!(
            disk.get_near(&name(id), slot.place).unwrap().unwrap(),
            id.to_le_bytes()
        );
    }
    verify(&reader.disk, 0..70);
    drop(reader);
    obsolete.remove();
    drop(disk);
    let (disk, label) = Disk::open(&dir).unwrap();
    assert_eq!(label.unwrap(), [2; 32]);
    verify(&disk, 0..70);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn migration_failure_restores_the_index_exactly_once() {
    let dir = folder("move-retry");
    let (mut disk, _) = Disk::open(&dir).unwrap();
    let mut expected: Vec<Slot> = (0..36).map(|i| append(&mut disk, i)).collect();
    disk.commit(&[1; 32]).unwrap();
    let merge = disk.merge();
    let pending = table_path(&dir, merge.new.0);
    fs::create_dir(&pending).unwrap();
    let result = merge.run();
    assert!(result.is_err());
    assert!(disk.end_merge(merge, result).is_err());
    fs::remove_dir(pending).unwrap();
    assert_eq!(disk.recent.count, 36);
    verify(&disk, 0..36);
    let merge = disk.merge();
    merge.run().unwrap();
    let mut writer = disk.start_apart().unwrap();
    assert!(disk.end_merge(merge, Ok(())).is_err());
    expected.push(append(&mut writer, 36));
    writer.commit(&[2; 32]).unwrap();
    disk.end_apart(Some(writer));
    assert_eq!(disk.recent.count, 37);
    disk.settle().unwrap();
    expected.sort();
    assert_eq!(contents(&disk.table), expected);
    drop(disk);
    verify(&Disk::open(&dir).unwrap().0, 0..37);
    fs::remove_dir_all(dir).unwrap();
}
