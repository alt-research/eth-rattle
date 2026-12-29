// A commit that also makes a new table publishes one head: the table,
// the extent and the label change together or not at all. Each image
// is a new folder, so dropping a Leftover later cannot change it.
use super::*;
use std::fs;

// Everything so far is in the table, and the next commit has to make
// a new one because the lists in memory are full.
fn prepared(name: &str) -> (String, Disk) {
    let dir = folder(name);
    let (mut disk, _) = Disk::open(&dir).unwrap();
    disk.least_merged = 2;
    add(&mut disk, 0, 4);
    disk.commit(&[1; 32]).unwrap();
    (dir, disk)
}

// A folder with a head, the pieces file and some tables.
fn image(place: &str, head: &[u8], pieces: &[u8], tables: &[(u64, &[u8])]) -> String {
    let dir = format!("{place}-image");
    fs::create_dir(&dir).unwrap();
    fs::write(format!("{dir}/head"), head).unwrap();
    fs::write(format!("{dir}/pieces-0"), pieces).unwrap();
    for (number, bytes) in tables {
        fs::write(table_path(&dir, *number), *bytes).unwrap();
    }
    dir
}

// The commit the head names is complete on its own: its label, its
// extent and its keys, and no file of another. Then it goes on as usual.
fn opens(dir: &str, summary: &Summary, label: u8, until: u64) {
    let (mut disk, saved) = Disk::open(dir).unwrap();
    assert_eq!(saved.unwrap(), [label; 32]);
    assert_eq!(&disk.summary, summary);
    assert_eq!(size_of(&disk.pieces).unwrap(), summary.end);
    check(&disk, 0, until);
    for number in until..8 {
        assert!(!disk.has(&hash(number)).unwrap());
    }
    let mut left: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    left.sort();
    let mut wanted = vec![
        String::from("head"),
        String::from("pieces-0"),
        format!("table-{}", summary.table),
    ];
    if left.contains(&String::from("head.new")) {
        wanted.push(String::from("head.new"));
    }
    wanted.sort();
    assert_eq!(left, wanted);
    add(&mut disk, 100, 101);
    disk.commit(&[3; 32]).unwrap();
    let again = open_again(disk);
    check(&again, 0, until);
    assert_eq!(again.get(&hash(100)).unwrap(), Some(piece(100)));
    for number in until..8 {
        assert!(!again.has(&hash(number)).unwrap());
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn publication_keeps_the_old_commit_until_the_rename() {
    let (dir, mut disk) = prepared("publication-old");
    let old = disk.summary.clone();
    let old_head = fs::read(format!("{dir}/head")).unwrap();
    let old_table = fs::read(table_path(&dir, old.table)).unwrap();
    let old_pieces = fs::read(disk.path()).unwrap();
    assert_eq!(old_pieces.len() as u64, old.end);
    add(&mut disk, 4, 8);
    disk.commit(&[2; 32]).unwrap();
    assert_eq!(disk.summary.table, old.table + 1);
    let new = disk.summary.clone();
    let new_head = fs::read(format!("{dir}/head")).unwrap();
    let new_table = fs::read(table_path(&dir, new.table)).unwrap();
    let new_pieces = fs::read(disk.path()).unwrap();
    drop(disk);
    assert!(new.end > old.end);

    // The whole new tail is in the file, a torn part of it, or more
    // than ever belonged to it. The old head still wins.
    let mut longer = new_pieces.clone();
    longer.extend_from_slice(&[7; 31]);
    let mut torn = old_pieces.clone();
    torn.extend_from_slice(&new_pieces[old.end as usize..old.end as usize + 7]);
    assert_eq!(torn.len() as u64, old.end + 7);
    let kept = [
        (&torn[..], "torn"),
        (&new_pieces[..], "whole"),
        (&longer[..], "longer"),
    ];
    for (pieces, name) in kept {
        let cut = image(
            &format!("{dir}-{name}"),
            &old_head,
            pieces,
            &[(old.table, &old_table)],
        );
        opens(&cut, &old, 1, 4);
    }
    // The new table is complete and its name is durable. Until a head
    // names it, it is nobody's, even beside a finished candidate.
    for candidate in [false, true] {
        let cut = image(
            &format!("{dir}-built-{candidate}"),
            &old_head,
            &longer,
            &[(old.table, &old_table), (new.table, &new_table)],
        );
        if candidate {
            fs::write(format!("{cut}/head.new"), &new_head).unwrap();
        }
        opens(&cut, &old, 1, 4);
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn publication_shows_the_new_commit_whole() {
    let (dir, mut disk) = prepared("publication-new");
    let old = disk.summary.clone();
    let old_head = fs::read(format!("{dir}/head")).unwrap();
    let old_table = fs::read(table_path(&dir, old.table)).unwrap();
    add(&mut disk, 4, 8);
    disk.commit(&[2; 32]).unwrap();
    let new = disk.summary.clone();
    let new_head = fs::read(format!("{dir}/head")).unwrap();
    let new_table = fs::read(table_path(&dir, new.table)).unwrap();
    let new_pieces = fs::read(disk.path()).unwrap();
    drop(disk);

    // Before the submitting thread is told, the old table is still
    // there. After the cleanup, only the files the head names are.
    for (tables, name) in [
        (
            vec![(old.table, &old_table[..]), (new.table, &new_table[..])],
            "both",
        ),
        (vec![(new.table, &new_table[..])], "new"),
    ] {
        let cut = image(&format!("{dir}-{name}"), &new_head, &new_pieces, &tables);
        opens(&cut, &new, 2, 8);
    }
    // The previous name beside the new one changes nothing.
    let cut = image(
        &format!("{dir}-staged"),
        &new_head,
        &new_pieces,
        &[(new.table, &new_table)],
    );
    fs::write(format!("{cut}/head.new"), &old_head).unwrap();
    opens(&cut, &new, 2, 8);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn publication_refuses_what_it_cannot_show_whole() {
    let (dir, mut disk) = prepared("publication-lacking");
    let old = disk.summary.clone();
    add(&mut disk, 4, 8);
    disk.commit(&[2; 32]).unwrap();
    let new = disk.summary.clone();
    let new_head = fs::read(format!("{dir}/head")).unwrap();
    let new_table = fs::read(table_path(&dir, new.table)).unwrap();
    let new_pieces = fs::read(disk.path()).unwrap();
    drop(disk);

    // A head that names a table nobody kept. Nothing is made up for it.
    let cut = image(
        &format!("{dir}-no-table"),
        &new_head,
        &new_pieces,
        &[(old.table, &new_table[..])],
    );
    assert!(Disk::open(&cut).is_err());
    assert!(!fs::exists(table_path(&cut, new.table)).unwrap());
    assert_eq!(fs::read(format!("{cut}/head")).unwrap(), new_head);
    fs::remove_dir_all(cut).unwrap();

    // A head beyond what the pieces file holds, by one piece or by
    // part of one. Both files stay as they are.
    for length in [old.end, new.end - 9] {
        let cut = image(
            &format!("{dir}-short-{}", new.end - length),
            &new_head,
            &new_pieces[..length as usize],
            &[(new.table, &new_table)],
        );
        assert!(Disk::open(&cut).is_err());
        assert_eq!(
            size_of(&open(&format!("{cut}/pieces-0")).unwrap()).unwrap(),
            length
        );
        assert_eq!(fs::read(format!("{cut}/head")).unwrap(), new_head);
        fs::remove_dir_all(cut).unwrap();
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn publication_cuts_an_abandoned_tail_before_the_sync() {
    let (dir, mut disk) = prepared("publication-cut");
    let old = disk.summary.clone();
    // A save that fails has left more in the file than this retry wants.
    let mut writer = disk.start_apart().unwrap();
    add(&mut writer, 4, 40);
    writer.flush().unwrap();
    drop(writer);
    disk.end_apart(None);
    assert!(size_of(&disk.pieces).unwrap() > old.end);

    add(&mut disk, 4, 8);
    disk.commit(&[2; 32]).unwrap();
    // Nothing is left for a restart to repair.
    assert_eq!(size_of(&disk.pieces).unwrap(), disk.summary.end);

    // The cut is named exactly: nothing when the file is right, all that
    // is beyond the extent otherwise, and nothing at all for an extent
    // that the file falls short of or that isn't aligned.
    assert_eq!(layout::spare(old.merged, old.end, old.end), Some(false));
    assert_eq!(layout::spare(old.merged, old.end, old.end + 31), Some(true));
    assert_eq!(layout::spare(old.merged, old.end, old.end - 16), None);
    assert_eq!(layout::spare(old.merged, old.end + 8, old.end + 31), None);
    assert_eq!(layout::spare(old.merged + 8, old.end, old.end + 31), None);

    let cut = image(
        &format!("{dir}-cut"),
        &fs::read(format!("{dir}/head")).unwrap(),
        &fs::read(disk.path()).unwrap(),
        &[(
            disk.summary.table,
            &fs::read(table_path(&dir, disk.summary.table)).unwrap(),
        )],
    );
    let (again, label) = Disk::open(&cut).unwrap();
    assert_eq!(label.unwrap(), [2; 32]);
    assert_eq!(&again.summary, &disk.summary);
    assert_eq!(size_of(&again.pieces).unwrap(), again.summary.end);
    check(&again, 0, 8);
    fs::remove_dir_all(cut).unwrap();
    drop((disk, again));
    fs::remove_dir_all(dir).unwrap();
}
