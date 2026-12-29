// A single transition for tools/power_cuts/faults.py. Each invocation
// works in a private test directory created by that driver.
use disk::{Disk, Hash};
use std::env;

const MANY: u64 = 1 << 20;
// Enough new pieces that a commit has to make a new table as well.
const FLOOD: u64 = 1 << 21;
const DIR: &str = "fixture";

fn key(i: u64) -> Hash {
    // Distinct keys spread over the buckets.
    let mut hash = [0; 32];
    hash[..8].copy_from_slice(&i.wrapping_mul(0x9e37_79b9_7f4a_7c15).to_be_bytes());
    hash
}

fn put(disk: &mut Disk, i: u64) -> Result<(), String> {
    disk.add(&key(i), &i.to_be_bytes()).map(|_| ())
}

fn check(disk: &Disk, i: u64, present: bool) {
    assert_eq!(
        disk.get(&key(i)).unwrap(),
        present.then(|| i.to_be_bytes().to_vec())
    );
}

fn verify(mut disk: Disk, label: Vec<u8>, op: &str) {
    // Merging changes the table but preserves the label.
    let new = if op == "merge" {
        std::path::Path::new("fixture/table-1").exists()
    } else {
        label == [2; 32]
    };
    let expected = if new && op != "merge" { 2 } else { 1 };
    assert_eq!(label, [expected; 32]);
    check(&disk, 0, !new || op != "copy");
    check(&disk, 3, true);
    check(&disk, 4, op == "merge" || (op != "copy" && new));
    if op == "merge" {
        assert_eq!(disk.len(), MANY);
        check(&disk, MANY - 1, true);
    }
    // A commit with a new table has every piece of both commits or
    // only those of the first, and keeps its pieces file.
    if op == "switch" {
        assert_eq!(disk.len(), if new { 4 + FLOOD } else { 4 });
        check(&disk, 3 + FLOOD, new);
    }
    // The save that failed has left nothing, whichever commit won.
    if op == "retry" {
        assert_eq!(disk.len(), if new { 5 } else { 4 });
        for i in 5..40 {
            check(&disk, i, false);
        }
    }
    if op == "copy" {
        assert_eq!(disk.path().ends_with("pieces-1"), new);
    }
    let later = if op == "switch" { 4 + FLOOD } else { MANY + 1 };
    put(&mut disk, later).unwrap();
    disk.commit(&[3; 32]).unwrap();
    drop(disk);
    let (disk, label) = Disk::open(DIR).unwrap();
    assert_eq!(label.unwrap(), [3; 32]);
    check(&disk, later, true);
    disk::inspect(DIR).unwrap();
    println!("{}", if new { "new" } else { "old" });
}

fn run() -> Result<(), String> {
    let args: Vec<_> = env::args().collect();
    let op = match args.get(1).map(String::as_str) {
        Some(op @ ("seed" | "verify")) if args.len() == 3 => op,
        Some(op @ ("save" | "merge" | "copy" | "switch" | "retry")) if args.len() == 2 => op,
        _ => return Err(String::from("run this with tools/power_cuts/faults.py")),
    };
    if op == "seed" {
        std::fs::create_dir(DIR).map_err(|error| error.to_string())?;
    } else if !std::path::Path::new("fixture/head").is_file() {
        return Err(String::from("missing test fixture"));
    }
    let (mut disk, label) = Disk::open(DIR)?;
    match op {
        "seed" => {
            assert!(label.is_none());
            let count = if args[2] == "merge" { MANY } else { 4 };
            for i in 0..count {
                put(&mut disk, i)?;
            }
            disk.commit(&[1; 32])?;
        }
        "save" => {
            let mut writer = disk.start_apart()?;
            put(&mut writer, 4)?;
            writer.commit(&[2; 32])?;
            disk.end_apart(Some(writer));
        }
        "merge" => {
            let merge = disk.start_merge().unwrap();
            let result = merge.run();
            disk.end_merge(merge, result)?;
        }
        "copy" => {
            let mut copy = disk.start_copy()?;
            for i in 1..4 {
                put(&mut copy, i)?;
            }
            copy.prepare()?;
            copy.finish(&[2; 32])?;
            disk.replace(copy)?.remove();
        }
        "switch" => {
            // The lists in memory are full, so this commit makes a new
            // table. The table, the extent and the label travel in one head.
            for i in 4..4 + FLOOD {
                put(&mut disk, i)?;
            }
            disk.commit(&[2; 32])?;
        }
        "retry" => {
            // A save that fails has left more in the file than the next
            // one wants. That one cuts it off before it syncs the data.
            let mut writer = disk.start_apart()?;
            for i in 4..40 {
                put(&mut writer, i)?;
            }
            writer.flush()?;
            drop(writer);
            disk.end_apart(None);
            let mut writer = disk.start_apart()?;
            put(&mut writer, 4)?;
            writer.commit(&[2; 32])?;
            disk.end_apart(Some(writer));
        }
        "verify" => verify(disk, label.unwrap(), &args[2]),
        _ => panic!("unknown test operation"),
    }
    Ok(())
}

fn main() {
    if let Err(problem) = run() {
        eprintln!("{problem}");
        std::process::exit(65);
    }
}
