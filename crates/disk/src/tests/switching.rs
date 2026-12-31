use super::*;
use std::fs;

fn seeded(name: &str) -> (String, Disk) {
    let dir = folder(name);
    let (mut disk, _) = Disk::open(&dir).unwrap();
    disk.least_merged = 4;
    add(&mut disk, 0, 4);
    disk.commit(b"before").unwrap();
    (dir, disk)
}

#[test]
fn switch_only_the_owner_can_start_a_merge() {
    let (dir, mut disk) = seeded("switch-owner");
    let mut writer = disk.start_apart().unwrap();
    assert!(disk.start_merge().is_none());
    assert!(writer.start_merge().is_none());
    add(&mut writer, 4, 6);
    writer.commit(b"after").unwrap();
    disk.end_apart(Some(writer));
    let merge = disk.start_merge().unwrap();
    let result = merge.run();
    drop(disk.end_merge(merge, result).unwrap());
    check(&open_again(disk), 0, 6);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn switch_a_late_completion_cannot_unlink_a_reused_generation() {
    let (dir, mut disk) = seeded("switch-reuse");
    let late = disk.start_merge().unwrap();
    late.run().unwrap();
    // A producer has finished but its result has not been delivered.
    drop(disk);
    let (mut disk, _) = Disk::open(&dir).unwrap();
    disk.settle().unwrap();
    assert_eq!(late.new.0, disk.summary.table);
    drop(disk.end_merge(late, Ok(())).unwrap());
    check(&open_again(disk), 0, 4);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn switch_a_late_completion_cannot_unlink_a_retry_in_flight() {
    let (dir, mut disk) = seeded("switch-in-flight");
    let late = disk.start_merge().unwrap();
    late.run().unwrap();
    drop(disk);
    let (mut disk, _) = Disk::open(&dir).unwrap();
    let retry = disk.merge();
    retry.run().unwrap();
    let stale = disk.end_merge(late, Ok(())).unwrap();
    assert!(disk.merging.is_some());
    drop(disk.end_merge(retry, Ok(())).unwrap());
    drop(stale);
    check(&open_again(disk), 0, 4);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn switch_all_completion_orders_preserve_the_committed_tail() {
    for save_ok in [false, true] {
        for built in [false, true] {
            for save_first in [false, true] {
                let (dir, mut disk) = seeded("switch-orders");
                let old = disk.view();
                let merge = disk.start_merge().unwrap();
                let fence = merge.end;
                let old_id = merge.old.0;
                let view = disk.view();
                let mut writer = disk.start_apart().unwrap();
                // The writer and builder share the input, not the mutable Disk.
                let (result, saved) = std::thread::scope(|scope| {
                    let job = scope.spawn(|| {
                        if built {
                            merge.run()
                        } else {
                            Err(String::from("failed build"))
                        }
                    });
                    add(&mut writer, 4, 8);
                    let saved = if save_ok {
                        writer.commit(b"after").unwrap();
                        Some(writer)
                    } else {
                        writer.flush().unwrap();
                        None
                    };
                    (job.join().unwrap(), saved)
                });
                let mut saved = saved;
                if save_first {
                    disk.end_apart(saved.take());
                }
                let switched = disk.end_merge(merge, result);
                assert_eq!(switched.is_ok(), built && save_first);
                if !save_first {
                    disk.end_apart(saved.take());
                }
                assert!(!disk.is_saving() && disk.merging.is_none());
                let end = if save_ok { 8 } else { 4 };
                let expected: &[u8] = if save_ok { b"after" } else { b"before" };
                assert_eq!(disk.label.as_slice(), expected);
                assert_eq!(disk.len(), end);
                if built && save_first {
                    assert_eq!(disk.summary.table, old_id + 1);
                    assert_eq!(disk.summary.merged, fence);
                    assert_eq!(disk.recent.count, end as usize - 4);
                } else {
                    assert_eq!(disk.summary.table, old_id);
                    assert_eq!(disk.recent.count, end as usize);
                }
                drop(switched);
                check(&old.disk, 0, 4);
                check(&view.disk, 0, 4);
                check(&disk, 0, end);
                drop((old, view));
                let mut disk = open_again(disk);
                assert_eq!(disk.label.as_slice(), expected);
                assert_eq!(disk.len(), end);
                check(&disk, 0, end);
                add(&mut disk, end, end + 1);
                disk.commit(b"continue").unwrap();
                check(&open_again(disk), 0, end + 1);
                fs::remove_dir_all(dir).unwrap();
            }
        }
    }
}

#[test]
fn switch_rejects_a_mismatched_fence_before_publication() {
    for bad in 0..5 {
        let (dir, mut disk) = seeded("switch-fence");
        let before = disk.summary.clone();
        let mut merge = disk.start_merge().unwrap();
        merge.run().unwrap();
        match bad {
            0 => merge.end -= STEP,
            1 => merge.end += STEP,
            2 => merge.old.0 += 1,
            3 => merge.old.1 *= 2,
            _ => merge.new.0 = merge.old.0,
        }
        assert!(disk.end_merge(merge, Ok(())).is_err());
        assert_eq!(disk.summary, before);
        assert_eq!(head_in(&dir).unwrap().unwrap().0, before);
        assert_eq!(disk.recent.count, 4);
        check(&disk, 0, 4);
        disk.settle().unwrap();
        check(&open_again(disk), 0, 4);
        fs::remove_dir_all(dir).unwrap();
    }
}
