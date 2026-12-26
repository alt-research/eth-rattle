// Makes the file of a state for the first time. Its values come in any order and from many
// threads. They first go to a file of their own, in blocks that each have one part of the
// keys. Then each part is sorted by itself and written to its pages.
//
// `rewrite` makes a larger file from one that is too full.

use std::fs::{File, OpenOptions, remove_file};
use std::io::{Error, ErrorKind};
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use threads::share_out;

use crate::base::{self, Base, Change, Later, SPARE, pages_for, room_for};
use crate::key::{Key, Secret, u64_at};
use crate::page::{MOST_VALUE, PREFIX};

/// How many parts there are, as a power of two.
const PARTS_LOG: u32 = 10;
/// How much of a part is in memory before it goes to the file.
const BLOCK_SIZE: usize = 1 << 18;
/// How many parts are sorted at the same time. Each can take some hundred megabytes.
const SORTERS: usize = 8;
/// With fewer pages than this, one thread is faster.
const MANY_PAGES: u64 = 1 << 10;

#[derive(Default)]
struct Part {
    waiting: Vec<u8>,
    /// Where its blocks start and how long they are.
    blocks: Vec<(u64, usize)>,
}

pub(crate) struct Maker {
    file: File,
    path: String,
    end: AtomicU64,
    /// What all values take on their pages.
    room: AtomicU64,
    parts: Vec<Mutex<Part>>,
}

fn part_of(key: &Key) -> usize {
    (key.high >> (64 - PARTS_LOG)) as usize
}

/// The first half of the first and the last key that belong to a part.
fn first_of(part: usize) -> u64 {
    (part as u64) << (64 - PARTS_LOG)
}

fn last_of(part: usize) -> u64 {
    first_of(part) | (u64::MAX >> PARTS_LOG)
}

impl Maker {
    pub(crate) fn new(path: &str) -> Result<Maker, Error> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;
        let mut parts = Vec::with_capacity(1 << PARTS_LOG);
        for _ in 0..1 << PARTS_LOG {
            parts.push(Mutex::new(Part::default()));
        }
        Ok(Maker {
            file,
            path: String::from(path),
            end: AtomicU64::new(0),
            room: AtomicU64::new(0),
            parts,
        })
    }

    /// Adds a value. No key may come twice.
    pub(crate) fn add(&self, key: &Key, value: &[u8]) -> Result<(), Error> {
        if value.len() > MOST_VALUE {
            return Err(Error::from(ErrorKind::InvalidInput));
        }
        self.room.fetch_add(room_for(value), Ordering::Relaxed);
        let mut part = self.parts[part_of(key)]
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        part.waiting.extend_from_slice(&key.high.to_le_bytes());
        part.waiting.extend_from_slice(&key.low.to_le_bytes());
        part.waiting.push(value.len() as u8);
        part.waiting.extend_from_slice(value);
        if part.waiting.len() < BLOCK_SIZE {
            return Ok(());
        }
        let block = std::mem::take(&mut part.waiting);
        let start = self.end.fetch_add(block.len() as u64, Ordering::Relaxed);
        part.blocks.push((start, block.len()));
        drop(part);
        self.file.write_all_at(&block, start)
    }

    /// All values of a part, sorted.
    fn sorted(&self, index: usize) -> Result<Vec<Change>, Error> {
        let mut part = self.parts[index]
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut bytes = std::mem::take(&mut part.waiting);
        for (start, size) in &part.blocks {
            let at = bytes.len();
            bytes.resize(at + size, 0);
            self.file.read_exact_at(&mut bytes[at..], *start)?;
        }
        drop(part);
        let mut values = Vec::new();
        let mut at = 0;
        while at + PREFIX <= bytes.len() {
            let start = at + PREFIX;
            let end = start + bytes[at + 16] as usize;
            if end > bytes.len() {
                return Err(Error::from(ErrorKind::InvalidData));
            }
            values.push(Change {
                key: Key {
                    high: u64_at(&bytes, at),
                    low: u64_at(&bytes, at + 8),
                },
                value: Some(bytes[start..end].to_vec()),
            });
            at = end;
        }
        values.sort_unstable_by_key(|value| value.key);
        for i in 1..values.len() {
            if values[i - 1].key == values[i].key {
                return Err(Error::from(ErrorKind::AlreadyExists));
            }
        }
        Ok(values)
    }

    /// Makes the file, which is on the disk when this returns.
    pub(crate) fn finish(self, path: &str, secret: Secret) -> Result<Base, Error> {
        let pages = pages_for(self.room.load(Ordering::Relaxed));
        let base = Base::new(path, pages, secret)?;
        write_all(&base, SORTERS, |part| self.sorted(part))?;
        Ok(base)
    }
}

/// Writes all pages of a new file, which are on the disk when this returns. `values_of` gives
/// the sorted values of each part.
fn write_all(
    base: &Base,
    threads: usize,
    values_of: impl Fn(usize) -> Result<Vec<Change>, Error> + Sync,
) -> Result<(), Error> {
    let first_page = |part: usize| base.page_of(first_of(part));
    let parts = 1 << PARTS_LOG;
    let has_many = base.pages >= MANY_PAGES;
    let written: Vec<Result<Vec<Later>, Error>> = share_out(
        parts,
        if has_many { threads } else { 1 },
        || (),
        |_, part| {
            let end = if part + 1 < parts {
                Some(first_page(part + 1))
            } else {
                None
            };
            let left = base.fill(first_page(part), end, values_of(part)?)?;
            // Not all at the end, since nobody else could read anything while the disk is busy.
            if has_many {
                base.sync()?;
            }
            Ok(left)
        },
    );
    for left in written {
        for later in left? {
            finish_later(base, later)?;
        }
    }
    base.sync()
}

/// Makes a new file with the values of an old one after some changes, which are sorted. All
/// values together take about so many bytes at most.
pub(crate) fn rewrite(
    old: &Base,
    changes: &[Change],
    room: u64,
    path: &str,
    threads: usize,
) -> Result<Base, Error> {
    let base = Base::new(path, pages_for(room), old.secret())?;
    let written = write_all(&base, threads, |part| {
        let (first, last) = (first_of(part), last_of(part));
        let values = old.range(first, last)?;
        let start = changes.partition_point(|change| change.key.high < first);
        let end = changes.partition_point(|change| change.key.high <= last);
        Ok(merge(values, &changes[start..end]))
    });
    if let Err(error) = written {
        base.cut();
        let _ = base::remove(path);
        return Err(error);
    }
    Ok(base)
}

/// Sorted values after sorted changes.
fn merge(values: Vec<Change>, changes: &[Change]) -> Vec<Change> {
    let mut merged = Vec::with_capacity(values.len() + changes.len());
    let mut i = 0;
    for value in values {
        while i < changes.len() && changes[i].key < value.key {
            merged.push(changes[i].clone());
            i += 1;
        }
        if i == changes.len() || changes[i].key != value.key {
            merged.push(value);
        }
    }
    merged.extend_from_slice(&changes[i..]);
    merged.retain(|change| change.value.is_some());
    merged
}

/// If it couldn't be finished, maybe since the disk is full, then others need the room.
impl Drop for Maker {
    fn drop(&mut self) {
        let _ = remove_file(&self.path);
    }
}

/// Does what is left on some page, and whatever that leaves on the pages after it.
pub(crate) fn finish_later(base: &Base, later: Later) -> Result<usize, Error> {
    let (left, damaged) = base.change(Some(later), &[], base.pages + SPARE)?;
    match left {
        // Even the last page is full.
        Some(_) => Err(Error::from(ErrorKind::StorageFull)),
        None => Ok(damaged),
    }
}
