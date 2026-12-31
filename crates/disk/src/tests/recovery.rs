use super::*;
use std::fs;

fn prepared(name: &str) -> (String, Disk, Merge) {
    let dir = folder(name);
    let (mut disk, _) = Disk::open(&dir).unwrap();
    add(&mut disk, 0, 6);
    disk.commit(&[1; 32]).unwrap();
    let merge = disk.merge();
    merge.run().unwrap();
    add(&mut disk, 6, 10);
    disk.commit(&[2; 32]).unwrap();
    (dir, disk, merge)
}

#[test]
fn recovery_does_not_publish_a_resized_candidate() {
    for short in [true, false] {
        let (dir, mut disk, merge) = prepared("recovery-size");
        let head = format!("{dir}/head");
        let before = fs::read(&head).unwrap();
        let old = table_path(&dir, merge.old.0);
        let candidate = table_path(&dir, merge.new.0);
        let bytes = layout::table_size(merge.new.1).unwrap();
        open(&candidate)
            .unwrap()
            .set_len(if short { bytes - 1 } else { bytes + 1 })
            .unwrap();
        assert!(disk.end_merge(merge, Ok(())).is_err());
        assert_eq!(fs::read(&head).unwrap(), before);
        assert!(fs::exists(&old).unwrap());
        check(&disk, 0, 10);
        drop(disk);
        let (mut disk, label) = Disk::open(&dir).unwrap();
        assert_eq!(label.unwrap(), [2; 32]);
        assert!(!fs::exists(&candidate).unwrap());
        check(&disk, 0, 10);
        disk.settle().unwrap();
        add(&mut disk, 10, 11);
        disk.commit(&[3; 32]).unwrap();
        check(&open_again(disk), 0, 11);
        fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn recovery_keeps_the_tail_across_both_heads_and_repeated_cleanup() {
    for new_head in [false, true] {
        for trimmed in [false, true] {
            for removed in [false, true] {
                let (dir, mut disk, merge) = prepared("recovery-repeat");
                let path = format!("{dir}/head");
                let old = fs::read(&path).unwrap();
                let old_table = table_path(&dir, merge.old.0);
                let new_table = table_path(&dir, merge.new.0);
                let boundary = merge.end;
                let prior = disk.summary.merged;
                let end = disk.summary.end;
                let left = disk.end_merge(merge, Ok(())).unwrap();
                let new = fs::read(&path).unwrap();
                let cut = format!("{dir}-cut");
                fs::create_dir(&cut).unwrap();
                let pieces = format!("{cut}/pieces-0");
                fs::copy(disk.path(), &pieces).unwrap();
                if !trimmed {
                    open(&pieces).unwrap().set_len(end + 31).unwrap();
                }
                if !removed || !new_head {
                    fs::copy(&old_table, format!("{cut}/table-0")).unwrap();
                }
                if !removed || new_head {
                    fs::copy(&new_table, format!("{cut}/table-1")).unwrap();
                }
                fs::write(format!("{cut}/head"), if new_head { &new } else { &old }).unwrap();
                // The other header, even if well-formed, cannot win.
                fs::write(
                    format!("{cut}/head.new"),
                    if new_head { &old } else { &new },
                )
                .unwrap();
                drop((disk, left));
                for _ in 0..2 {
                    let (again, label) = Disk::open(&cut).unwrap();
                    assert_eq!(label.unwrap(), [2; 32]);
                    assert_eq!(
                        again.summary.merged,
                        if new_head { boundary } else { prior }
                    );
                    assert_eq!(again.recent.count, if new_head { 4 } else { 10 });
                    assert_eq!(size_of(&again.pieces).unwrap(), end);
                    check(&again, 0, 10);
                }
                let (mut again, _) = Disk::open(&cut).unwrap();
                add(&mut again, 10, 13);
                again.commit(&[3; 32]).unwrap();
                again.settle().unwrap();
                check(&open_again(again), 0, 13);
                fs::remove_dir_all(cut).unwrap();
                fs::remove_dir_all(dir).unwrap();
            }
        }
    }
}

#[test]
fn recovery_leaves_both_generations_when_selected_tail_is_damaged() {
    let (dir, mut disk, merge) = prepared("recovery-bad-tail");
    let path = disk.path();
    let boundary = merge.end;
    let old_table = table_path(&dir, merge.old.0);
    let new_table = table_path(&dir, merge.new.0);
    let left = disk.end_merge(merge, Ok(())).unwrap();
    let mut bytes = fs::read(&path).unwrap();
    bytes[boundary as usize..boundary as usize + 4].fill(255);
    bytes.extend_from_slice(&[3; 32]);
    fs::write(&path, &bytes).unwrap();
    drop(disk);
    assert!(Disk::open(&dir).is_err());
    assert_eq!(fs::read(path).unwrap(), bytes);
    assert!(fs::exists(old_table).unwrap() && fs::exists(new_table).unwrap());
    drop(left);
    fs::remove_dir_all(dir).unwrap();
}
