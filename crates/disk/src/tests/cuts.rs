// Each fault lives in a new test folder. The label stands for the state
// that a caller expects to recover, not just the generation of the index.
use super::*;
use std::fs;

fn saved(name: &str) -> (String, Disk) {
    let folder = folder(name);
    let (mut disk, _) = Disk::open(&folder).unwrap();
    add(&mut disk, 0, 3);
    disk.commit(&[1; 32]).unwrap();
    disk.settle().unwrap();
    (folder, disk)
}

#[test]
fn a_failed_forced_merge_does_not_publish_the_save() {
    let (dir, mut disk) = saved("cut-full");
    disk.least_merged = 2;
    add(&mut disk, 3, 7);
    // The new table cannot be created. Even a full recent list must
    // obey the contract of commit when nobody else is merging.
    let next = table_path(&dir, disk.summary.table + 1);
    fs::create_dir(&next).unwrap();
    assert!(disk.commit(&[2; 32]).is_err());
    fs::remove_dir(next).unwrap();
    let label = Disk::label(&dir).unwrap().unwrap();
    assert_eq!(label, [1; 32]);
    check(&disk, 0, 3);
    let mut disk = open_again(disk);
    check(&disk, 0, 3);
    add(&mut disk, 3, 8);
    disk.commit(&[3; 32]).unwrap();
    check(&open_again(disk), 0, 8);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn an_unreadable_copy_keeps_the_previous_generation() {
    let (dir, disk) = saved("cut-unreadable");
    let old_pieces = disk.path();
    let old_table = table_path(&dir, disk.summary.table);
    let mut copy = disk.start_copy().unwrap();
    add(&mut copy, 1, 4);
    copy.prepare().unwrap();
    copy.finish(&[2; 32]).unwrap();
    // A damaged committed record plus a later, uncommitted tail.
    let mut bytes = fs::read(copy.path()).unwrap();
    bytes[STEP as usize..STEP as usize + 4].fill(255);
    bytes.extend_from_slice(&[7; 16]);
    let path = copy.path();
    fs::write(&path, &bytes).unwrap();
    drop((copy, disk));
    assert!(Disk::open(&dir).is_err());
    assert!(fs::exists(old_pieces).unwrap() && fs::exists(old_table).unwrap());
    assert_eq!(fs::read(path).unwrap(), bytes);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_shorter_retry_cuts_off_an_aborted_background_write() {
    let (dir, mut disk) = saved("cut-retry");
    let mut writer = disk.start_apart().unwrap();
    add(&mut writer, 3, 50);
    let new = format!("{dir}/head.new");
    fs::create_dir(&new).unwrap();
    assert!(writer.commit(&[2; 32]).is_err());
    fs::remove_dir(new).unwrap();
    disk.end_apart(None);
    let mut writer = disk.start_apart().unwrap();
    add(&mut writer, 3, 4);
    writer.commit(&[3; 32]).unwrap();
    disk.end_apart(Some(writer));
    // There should be nothing for recovery to repair after success.
    assert_eq!(size_of(&disk.pieces).unwrap(), disk.summary.end);
    assert_eq!(inspect(&dir).unwrap().anchor, [3; 32]);
    check(&open_again(disk), 0, 4);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_missing_committed_file_is_not_recreated() {
    let (dir, disk) = saved("cut-missing");
    let old = table_path(&dir, disk.summary.table);
    drop(disk);
    fs::remove_file(&old).unwrap();
    assert!(Disk::open(&dir).is_err());
    assert!(!fs::exists(&old).unwrap());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn an_aborted_need_all_cannot_move_the_next_base_past_the_end() {
    let (dir, mut disk) = saved("cut-need");
    let before = disk.summary.base;
    add(&mut disk, 3, 40);
    disk.need_all();
    let new = format!("{dir}/head.new");
    fs::create_dir(&new).unwrap();
    assert!(disk.commit(&[2; 32]).is_err());
    fs::remove_dir(new).unwrap();
    add(&mut disk, 3, 4);
    disk.commit(&[3; 32]).unwrap();
    let disk = open_again(disk);
    assert_eq!(disk.summary.base, before);
    assert_eq!(inspect(&dir).unwrap().anchor, [3; 32]);
    check(&disk, 0, 4);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_torn_committed_boundary_does_not_cut_the_live_log() {
    let (dir, disk) = saved("cut-boundary");
    let mut header = disk.summary.clone();
    header.end -= 1;
    header.merged = header.end;
    let path = disk.path();
    let original = fs::read(&path).unwrap();
    drop(disk);
    fs::write(format!("{dir}/head"), head_bytes(&header, &[1; 32])).unwrap();
    assert!(Disk::open(&dir).is_err());
    assert_eq!(fs::read(path).unwrap(), original);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn failed_finish_leaves_the_current_files_in_use() {
    let (dir, disk) = saved("cut-finish");
    let mut copy = disk.start_copy().unwrap();
    copy.least_merged = 2;
    add(&mut copy, 1, 5);
    let next = table_path(&dir, copy.summary.table + 1);
    fs::create_dir(&next).unwrap();
    assert!(copy.finish(&[2; 32]).is_err());
    fs::remove_dir(next).unwrap();
    assert!(copy.is_copy());
    copy.remove();
    assert_eq!(Disk::label(&dir).unwrap().unwrap(), [1; 32]);
    check(&open_again(disk), 0, 3);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn do_not_publish_a_short_flushed_file() {
    let (dir, mut disk) = saved("cut-short");
    let mut writer = disk.start_apart().unwrap();
    add(&mut writer, 3, 7);
    writer.flush().unwrap();
    writer.pieces.set_len(writer.end - 1).unwrap();
    assert!(writer.commit(&[2; 32]).is_err());
    disk.end_apart(None);
    assert_eq!(Disk::label(&dir).unwrap().unwrap(), [1; 32]);
    check(&open_again(disk), 0, 3);
    fs::remove_dir_all(dir).unwrap();
}

// The source stays open. Only the new folder is recovered, so dropping a
// Leftover or removing the old disk later cannot change the crash image.
fn image(folder: &str) -> String {
    let image = format!("{folder}-cut");
    fs::create_dir(&image).unwrap();
    for entry in fs::read_dir(folder).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().into_string().unwrap();
        let bytes = fs::read(format!("{folder}/{name}")).unwrap();
        fs::write(format!("{image}/{name}"), bytes).unwrap();
    }
    image
}

// Check the selected generation, including absence of pruned keys. Make
// another save and merge, and restart again. Just opening isn't enough.
fn recover(dir: String, expected: &Summary, label: u8, from: u64, to: u64) {
    let (mut disk, saved) = Disk::open(&dir).unwrap();
    assert_eq!(saved.unwrap(), [label; 32]);
    assert_eq!(&disk.summary, expected);
    assert_eq!(size_of(&disk.pieces).unwrap(), expected.end);
    assert_eq!(disk.len(), to - from);
    check(&disk, from, to);
    for i in 0..from {
        assert!(!disk.has(&hash(i)).unwrap());
    }
    let mut writer = disk.start_apart().unwrap();
    add(&mut writer, to, to + 3);
    writer.commit(&[9; 32]).unwrap();
    disk.end_apart(Some(writer));
    disk.settle().unwrap();
    drop(disk);
    let (disk, label) = Disk::open(&dir).unwrap();
    assert_eq!(label.unwrap(), [9; 32]);
    check(&disk, from, to + 3);
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 3);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn cuts_during_a_background_save() {
    let (dir, mut disk) = saved("cut-apart");
    let old = disk.summary.clone();
    let old_head = fs::read(format!("{dir}/head")).unwrap();
    let mut writer = disk.start_apart().unwrap();
    add(&mut writer, 3, 30);
    writer.flush().unwrap();
    // Lose all, part, or none of the new data. The old head still wins.
    for end in [old.end, old.end + 7, writer.end] {
        let cut = image(&dir);
        open(&format!("{cut}/pieces-{}", old.pieces))
            .unwrap()
            .set_len(end)
            .unwrap();
        recover(cut, &old, 1, 0, 3);
    }
    writer.commit(&[2; 32]).unwrap();
    let new_head = fs::read(format!("{dir}/head")).unwrap();
    // A short candidate, a complete one, or the previous name surviving
    // a rename without a directory sync. None may promote the tail.
    for n in [5, new_head.len(), 0] {
        let cut = image(&dir);
        fs::write(format!("{cut}/head"), &old_head).unwrap();
        if n != 0 {
            fs::write(format!("{cut}/head.new"), &new_head[..n]).unwrap();
        }
        recover(cut, &old, 1, 0, 3);
    }
    // The published head wins even before the submitting thread is told.
    recover(image(&dir), &writer.summary, 2, 0, 30);
    disk.end_apart(Some(writer));
    recover(image(&dir), &disk.summary, 2, 0, 30);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn cuts_during_merge_with_a_newer_save() {
    let (dir, mut disk) = saved("cut-merge");
    disk.least_merged = 4;
    add(&mut disk, 3, 7);
    disk.commit(&[2; 32]).unwrap();
    let old_view = disk.view();
    let merge = disk.start_merge().unwrap();
    let path = table_path(&dir, merge.new.0);
    merge.run().unwrap();
    let cut = image(&dir);
    open(&table_path(&cut, merge.new.0))
        .unwrap()
        .set_len(19)
        .unwrap();
    recover(cut, &disk.summary, 2, 0, 7);
    // A newer tail has to survive either result of the table switch.
    let mut writer = disk.start_apart().unwrap();
    add(&mut writer, 7, 11);
    writer.commit(&[3; 32]).unwrap();
    disk.end_apart(Some(writer));
    recover(image(&dir), &disk.summary, 3, 0, 11);
    let merged_end = merge.end;
    let left = disk.end_merge(merge, Ok(())).unwrap();
    assert!(left.is_in_use());
    assert_eq!(disk.summary.merged, merged_end);
    assert!(disk.summary.merged < disk.summary.end);
    assert!(fs::exists(path).unwrap());
    recover(image(&dir), &disk.summary, 3, 0, 11);
    check(&old_view.disk, 0, 7);
    drop(old_view);
    drop(left);
    recover(image(&dir), &disk.summary, 3, 0, 11);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn cuts_during_copy_with_runs_and_an_old_merge() {
    let (dir, mut disk) = saved("cut-copy");
    disk.least_merged = 32;
    add(&mut disk, 3, 40);
    disk.commit(&[2; 32]).unwrap();
    let merge = disk.start_merge().unwrap();
    merge.run().unwrap();
    let mut copy = disk.start_copy().unwrap();
    copy.least_merged = 2;
    add(&mut copy, 4, 40);
    assert!(!copy.runs.is_empty());
    recover(image(&dir), &disk.summary, 2, 0, 40);
    copy.prepare().unwrap();
    assert!(copy.runs.is_empty());
    recover(image(&dir), &disk.summary, 2, 0, 40);
    // A later save finishes while the collector is still at work.
    let mut writer = disk.start_apart().unwrap();
    add(&mut writer, 40, 43);
    writer.commit(&[3; 32]).unwrap();
    disk.end_apart(Some(writer));
    add(&mut copy, 40, 43);
    copy.prepare().unwrap();
    recover(image(&dir), &disk.summary, 3, 0, 43);
    let old_view = disk.view();
    copy.finish(&[3; 32]).unwrap();
    recover(image(&dir), &copy.summary, 3, 4, 43);
    let old = disk.replace(copy).unwrap();
    recover(image(&dir), &disk.summary, 3, 4, 43);
    // Only one old file has been removed when power goes away.
    let cut = image(&dir);
    fs::remove_file(format!("{cut}/pieces-{}", old.summary.pieces)).unwrap();
    recover(cut, &disk.summary, 3, 4, 43);
    old.remove();
    drop(disk.end_merge(merge, Ok(())).unwrap());
    check(&old_view.disk, 0, 43);
    recover(image(&dir), &disk.summary, 3, 4, 43);
    fs::remove_dir_all(dir).unwrap();
}
