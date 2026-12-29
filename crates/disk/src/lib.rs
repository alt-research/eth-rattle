// Pieces of data on disk, each of which is found by its hash. The nodes of the
// tries and the code of contracts are kept in this way.
//
// - `pieces-N` has the pieces, one after another. It only grows.
// - `table-N` says where each of them is, up to some piece. It is a hash table of
//   buckets with 256 places each. A piece that finds its bucket full goes into the next
//   one. Such a file never changes once it is complete.
// - `head` says how much of `pieces-N` counts and how much of that the table has, and
//   has a text from the user of this crate that belongs to it. It is replaced last and
//   as a whole. What a crash leaves besides that is thrown away.
//
// The places of the pieces after those in the table are in memory. When the files are
// opened again, they are found by going through the end of `pieces-N`. So a `commit`
// only writes at the end of one file. When there are many such pieces, a `Merge` makes a
// new table that has them too. It reads and writes the whole table once from its start to
// its end, and others can use the pieces meanwhile.
//
// Nothing goes away here. To get rid of what nobody needs any more, somebody makes a
// copy of the rest, while others go on with a `View` of the old files. A copy gets far more
// pieces than fit in memory, and hardly anybody asks for them before its end. So its places
// first go to sorted files, `run-N-M`, and all of them to a table at once later. A new table
// for each of these would write as much as all tables on the way have together.

#[rustfmt::skip]
#[cfg(not(cargo_build))]
mod layout;
#[cfg(cargo_build)]
mod layout {
    include!(concat!(env!("OUT_DIR"), "/layout.rs"));
}

mod inspect;
#[rustfmt::skip]
#[cfg(not(cargo_build))]
mod model;

use layout::{first_at, key_of, merged, used_slots};

pub use inspect::{Hint, Inspection, Piece, ReadIndex, inspect, inspect_with_index};
pub use layout::{extras_fit, record_end};

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Error, ErrorKind, Write};
use std::os::unix::fs::FileExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

pub type Hash = [u8; 32];

const BUCKET_SIZE: usize = 4096;
const SLOT_SIZE: usize = 16;
const SLOTS: usize = BUCKET_SIZE / SLOT_SIZE;
/// How many buckets the first table has.
const FIRST_BUCKETS: u64 = 64;
/// Pieces start at multiples of this, and the first one isn't at the very beginning,
/// so that no place is zero.
const STEP: u64 = 16;
/// A piece has its size and its hash before it.
const PREFIX: usize = 36;
const MAX_SIZE: usize = (1 << 24) - 1;
/// How much to collect before writing it.
const BUFFER_SIZE: usize = 1 << 20;
/// How many bytes of the pieces come at once when the files are opened.
const READ_SIZE: u64 = 32 << 20;
/// How many entries of a table to move at once.
const MOVED_AT_ONCE: usize = 1 << 20;
/// How many buckets are read and written at once if entries go into most of them.
const MANY_BUCKETS: u64 = 256;
/// There is a merge when this part of all places is in memory, but not with fewer places
/// than the first number, and always with the second one.
const SHARE: u64 = 8;
const LEAST_MERGED: usize = 1 << 20;
const MOST_MERGED: usize = 1 << 24;
/// A run of a copy has this many times the first number.
const LISTS_IN_RUN: usize = 16;
/// How many places of a run are read or written at once.
const RUN_READ: usize = 1 << 14;
/// How many bytes of the pieces somebody reads at once who goes through most of them, and after
/// how many others a region may have left the memory.
const REGION_SIZE: u64 = 1 << 20;
const REGIONS_KEPT: u64 = 1 << 13;
/// How many pieces of a region somebody has to need before all of it is read, and among how many
/// in all regions. Millions of accounts have the same storage as another one, which is anywhere.
const NEEDED: u64 = 8;
const NEEDS_KEPT: u64 = 1 << 17;
/// How many bytes come at once with a piece of a copy, up to its last page. A copy has most nodes
/// of a trie right after some of those below them, and whoever needs a node often needs one of
/// these next. A disk takes about as long for this as for one page.
const TOGETHER: u64 = 16 << 10;
const PAGE: u64 = 4096;
/// A copy that is smaller than this is in memory soon, and more bytes only take longer there.
const LARGE_COPY: u64 = 16 << 30;
/// How much higher the numbers of a copy's tables are, since there can be new tables of
/// the old files meanwhile.
const COPY_GAP: u64 = 1 << 20;
/// No piece takes less than this in the file, since it starts with its prefix.
const LEAST_ROOM: u64 = 3 * STEP;
/// Since version 4, nodes can have the places of others after them, which this file knows
/// nothing of. Older programs would take them for damaged.
const VERSION: u64 = 4;
const HEAD_SIZE: usize = 64;
/// Files from before version 3 have tables with 2 to the power of some number of buckets,
/// and those from before version 2 no place of their own for how much the table has.
#[cfg(test)]
const HEAD_SIZE_2: usize = 56;
#[cfg(test)]
const HEAD_SIZE_1: usize = 48;

/// What a slot of the table has: the first bytes of the hash, and where the piece is,
/// with its size in the last 24 bits. An empty one has no place.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
struct Slot {
    key: u64,
    place: u64,
}

/// An equal short key requires a read of the complete name.
enum Probe {
    Stop,
    Skip,
    Check,
}

impl Slot {
    fn start(&self) -> u64 {
        layout::start(self.place)
    }

    fn size(&self) -> usize {
        layout::size(self.place) as usize
    }
}

/// Where a piece may be. Nobody has to be right about that.
fn near_slot(hash: &Hash, near: u64) -> Slot {
    Slot {
        key: key_of(hash),
        place: near,
    }
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    let mut number = 0;
    let mut i = 0;
    while i < 8 {
        number |= (bytes[at + i] as u64) << (8 * i);
        i += 1;
    }
    number
}

#[cfg(test)]
fn put_u64(bytes: &mut [u8], at: usize, number: u64) {
    let mut i = 0;
    while i < 8 {
        bytes[at + i] = (number >> (8 * i)) as u8;
        i += 1;
    }
}

fn open(path: &str) -> Result<File, Error> {
    // Only constructors create files. A missing committed file is an error.
    OpenOptions::new().read(true).write(true).open(path)
}

fn size_of(file: &File) -> Result<u64, Error> {
    Ok(file.metadata()?.len())
}

// These two leave the file's own position alone, so several threads can use a file at once.

fn read_at(file: &File, at: u64, bytes: &mut [u8]) -> Result<(), Error> {
    file.read_exact_at(bytes, at)
}

fn write_at(file: &File, at: u64, bytes: &[u8]) -> Result<(), Error> {
    file.write_all_at(bytes, at)
}

/// Which regions of the pieces some threads have read as a whole, so that the system has them in
/// memory for a while.
#[derive(Debug)]
struct Fetched {
    /// For each region, how many had been read when it was, or zero.
    all: Vec<AtomicU64>,
    count: AtomicU64,
    /// For each other one, how many pieces of it somebody has needed lately, in the last 8 bits,
    /// and how many of all regions before the first of these.
    needed: Vec<AtomicU64>,
    needs: AtomicU64,
}

impl Fetched {
    fn new(end: u64) -> Fetched {
        let regions = (end / REGION_SIZE) as usize + 1;
        let (mut all, mut needed) = (Vec::new(), Vec::new());
        all.resize_with(regions, || AtomicU64::new(0));
        needed.resize_with(regions, || AtomicU64::new(0));
        Fetched {
            all,
            count: AtomicU64::new(1),
            needed,
            needs: AtomicU64::new(0),
        }
    }

    /// Notes that somebody needs the piece at this place. Reads the whole region if others there
    /// were needed lately and nobody has done that yet. If that fails, whoever needs a piece there
    /// hears of it.
    fn need(&self, file: &File, end: u64, at: u64) {
        let index = at / REGION_SIZE;
        let place = index as usize;
        let (Some(region), Some(needed)) = (self.all.get(place), self.needed.get(place)) else {
            return;
        };
        let (last, now) = (
            region.load(Ordering::Relaxed),
            self.count.load(Ordering::Relaxed),
        );
        if last != 0 && now.saturating_sub(last) <= REGIONS_KEPT {
            return;
        }
        let need = self.needs.fetch_add(1, Ordering::Relaxed);
        let lately = needed.load(Ordering::Relaxed);
        let (mut first, mut times) = (lately >> 8, lately & 0xff);
        if times == 0 || need.saturating_sub(first) > NEEDS_KEPT {
            (first, times) = (need, 0);
        }
        times += 1;
        if times < NEEDED {
            // If another thread does the same now, one of the two doesn't count.
            needed.store(first << 8 | times, Ordering::Relaxed);
            return;
        }
        needed.store(0, Ordering::Relaxed);
        let swapped = region.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed);
        if swapped.is_ok() {
            self.count.fetch_add(1, Ordering::Relaxed);
            let start = index * REGION_SIZE;
            let size = std::cmp::min(REGION_SIZE, end.saturating_sub(start));
            let _ = read_at(file, start, &mut vec![0; size as usize]);
        }
    }
}

/// A hash table in a file. Copies share the file.
#[derive(Clone)]
struct Table {
    file: Arc<File>,
    buckets: u64,
}

fn table_path(folder: &str, number: u64) -> String {
    format!("{folder}/table-{number}")
}

impl Table {
    /// A new one, in which nothing is.
    fn new(path: &str, buckets: u64) -> Result<Table, Error> {
        let file = File::create(path)?;
        file.set_len(BUCKET_SIZE as u64 * buckets)?;
        // The next head can name it before anything is written there.
        file.sync_all()?;
        Table::open(path, buckets)
    }

    fn open(path: &str, buckets: u64) -> Result<Table, Error> {
        Ok(Table {
            file: Arc::new(open(path)?),
            buckets,
        })
    }

    /// Larger keys never come before smaller ones. With 2 to the power of n buckets, this is
    /// the first n bits of the key.
    fn bucket_of(&self, key: u64) -> u64 {
        layout::home(key, self.buckets)
    }

    fn after(&self, bucket: u64) -> u64 {
        layout::after(bucket, self.buckets)
    }

    /// Reads one or more buckets.
    fn read(&self, bucket: u64, bytes: &mut [u8]) -> Result<(), Error> {
        read_at(&self.file, bucket * BUCKET_SIZE as u64, bytes)
    }

    fn write(&self, bucket: u64, bytes: &[u8]) -> Result<(), Error> {
        write_at(&self.file, bucket * BUCKET_SIZE as u64, bytes)
    }

    /// Live and read-only lookups follow the same bounded probe. Only an
    /// empty place ends the chain. A candidate can have the wrong name.
    fn look<T, E>(
        &self,
        key: u64,
        take: impl Fn(&Slot) -> Result<Option<T>, E>,
        fail: impl Fn(Error) -> E,
    ) -> Result<Option<T>, E> {
        let mut bucket = self.bucket_of(key);
        let mut bytes = vec![0; BUCKET_SIZE];
        for _ in 0..self.buckets {
            self.read(bucket, &mut bytes).map_err(&fail)?;
            for i in 0..SLOTS {
                let slot = slot_at(&bytes, i);
                match layout::probe(&slot, key) {
                    Probe::Stop => return Ok(None),
                    Probe::Skip => (),
                    Probe::Check => {
                        if let Some(found) = take(&slot)? {
                            return Ok(Some(found));
                        }
                    }
                }
            }
            bucket = self.after(bucket);
        }
        Ok(None)
    }

    /// Adds entries, which have to be sorted.
    fn add(&self, entries: &[Slot]) -> Result<(), Error> {
        let (first, last) = match (entries.first(), entries.last()) {
            (Some(first), Some(last)) => (self.bucket_of(first.key), self.bucket_of(last.key)),
            _ => return Ok(()),
        };
        let count = if entries.len() as u64 > (last - first) / 4 {
            std::cmp::min(MANY_BUCKETS, self.buckets)
        } else {
            1
        };
        let mut all = vec![0; BUCKET_SIZE * count as usize];
        let mut left = Vec::new();
        let mut i = 0;
        while i < entries.len() {
            let first = self.bucket_of(entries[i].key) / count * count;
            self.read(first, &mut all)?;
            while i < entries.len() && self.bucket_of(entries[i].key) < first + count {
                let bucket = self.bucket_of(entries[i].key);
                let start = (bucket - first) as usize * BUCKET_SIZE;
                let bytes = &mut all[start..start + BUCKET_SIZE];
                let mut used = used_slots(bytes);
                while i < entries.len() && self.bucket_of(entries[i].key) == bucket {
                    if used < SLOTS {
                        install(bytes, used, &entries[i])?;
                        used += 1;
                    } else {
                        left.push(entries[i]);
                    }
                    i += 1;
                }
            }
            self.write(first, &all)?;
        }
        // Those whose buckets are full.
        let mut bytes = vec![0; BUCKET_SIZE];
        for entry in &left {
            let mut bucket = self.bucket_of(entry.key);
            let mut tried = 0;
            loop {
                self.read(bucket, &mut bytes)?;
                let used = used_slots(&bytes);
                if used < SLOTS {
                    install(&mut bytes, used, entry)?;
                    self.write(bucket, &bytes)?;
                    break;
                }
                bucket = self.after(bucket);
                tried += 1;
                if tried == self.buckets {
                    // This can't be, since only 4 of 5 slots are used.
                    return Err(Error::from(ErrorKind::InvalidData));
                }
            }
        }
        Ok(())
    }
}

fn install(bytes: &mut [u8], i: usize, slot: &Slot) -> Result<(), Error> {
    if layout::install(bytes, i, slot) {
        Ok(())
    } else {
        Err(Error::from(ErrorKind::InvalidData))
    }
}

fn slot_at(bytes: &[u8], i: usize) -> Slot {
    let at = i * SLOT_SIZE;
    layout::slot(&bytes[at..at + SLOT_SIZE])
}

fn put_slot(bytes: &mut [u8], i: usize, slot: &Slot) {
    let at = i * SLOT_SIZE;
    layout::put_slot(&mut bytes[at..at + SLOT_SIZE], slot);
}

/// Places in memory, in sorted lists. Each has at least twice as many as the next, so
/// there are only a few.
#[derive(Clone, Default)]
struct Lists {
    lists: Vec<Arc<Vec<Slot>>>,
    count: usize,
}

impl Lists {
    /// Adds a sorted list.
    fn add(&mut self, mut new: Vec<Slot>) {
        self.count += new.len();
        while let Some(last) = self.lists.pop() {
            if last.len() / 2 >= new.len() {
                self.lists.push(last);
                break;
            }
            new = merged(&last, &new);
        }
        self.lists.push(Arc::new(new));
    }

    /// Takes all of them as one.
    fn take(&mut self) -> Vec<Slot> {
        let mut all = Vec::new();
        while let Some(last) = self.lists.pop() {
            all = merged(&last, &all);
        }
        self.count = 0;
        all
    }
}

/// Sorted places of a copy in a file, until its next table has them. Copies share the file.
#[derive(Clone)]
struct Run {
    file: Arc<File>,
    path: String,
    count: u64,
}

impl Run {
    fn new(path: String, entries: &[Slot]) -> Result<Run, Error> {
        File::create(&path)?;
        let file = open(&path)?;
        let mut at = 0;
        let mut bytes = Vec::new();
        for some in entries.chunks(RUN_READ) {
            bytes.resize(some.len() * SLOT_SIZE, 0);
            for (i, entry) in some.iter().enumerate() {
                put_slot(&mut bytes, i, entry);
            }
            write_at(&file, at, &bytes)?;
            at += bytes.len() as u64;
        }
        Ok(Run {
            file: Arc::new(file),
            path,
            count: entries.len() as u64,
        })
    }

    fn get(&self, index: u64) -> Result<Slot, Error> {
        let mut bytes = [0; SLOT_SIZE];
        read_at(&self.file, index * SLOT_SIZE as u64, &mut bytes)?;
        Ok(slot_at(&bytes, 0))
    }

    /// The index of the first entry with this key or a larger one. This takes many reads.
    fn first_at(&self, key: u64) -> Result<u64, Error> {
        let (mut low, mut high) = (0, self.count);
        while low < high {
            let middle = low + (high - low) / 2;
            if self.get(middle)?.key < key {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        Ok(low)
    }
}

/// Goes through a run from its start to its end.
struct Reader<'a> {
    run: &'a Run,
    /// Some of its entries, which of them is next, and how many of the run have been read.
    bytes: Vec<u8>,
    at: usize,
    read: u64,
}

impl Reader<'_> {
    fn new(run: &Run) -> Reader<'_> {
        Reader {
            run,
            bytes: Vec::new(),
            at: 0,
            read: 0,
        }
    }

    /// Takes the next entries as long as their keys are below a limit.
    fn take_below(&mut self, limit: u128, out: &mut Vec<Slot>) -> Result<(), Error> {
        loop {
            if self.at * SLOT_SIZE == self.bytes.len() {
                let count = std::cmp::min(self.run.count - self.read, RUN_READ as u64);
                if count == 0 {
                    return Ok(());
                }
                self.bytes.resize(count as usize * SLOT_SIZE, 0);
                read_at(
                    &self.run.file,
                    self.read * SLOT_SIZE as u64,
                    &mut self.bytes,
                )?;
                self.read += count;
                self.at = 0;
            }
            let slot = slot_at(&self.bytes, self.at);
            if !layout::below(slot.key, limit) {
                return Ok(());
            }
            out.push(slot);
            self.at += 1;
        }
    }
}

/// What `head` says.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Summary {
    /// The numbers in the names of the files.
    pieces: u64,
    table: u64,
    buckets: u64,
    /// How many pieces the table has, and where the next one starts.
    count: u64,
    merged: u64,
    /// Where the piece after the last one goes.
    end: u64,
    /// How large the pieces were when they were last copied.
    base: u64,
}

/// How many buckets a table for so many pieces has. Up to 4 of 5 slots are used. Then about
/// one in 4,000 buckets is full, and what doesn't fit goes into the next one. It is a multiple of
/// how many are read and written at once, or that is a multiple of it.
fn buckets_for(count: u64) -> u64 {
    let least = count / 4 * 5 / SLOTS as u64 + 1;
    if least <= MANY_BUCKETS {
        std::cmp::max(FIRST_BUCKETS, least.next_power_of_two())
    } else {
        least.div_ceil(MANY_BUCKETS) * MANY_BUCKETS
    }
}

/// Its files are too long to show.
impl std::fmt::Debug for Disk {
    fn fmt(&self, out: &mut std::fmt::Formatter) -> std::fmt::Result {
        out.write_str(&self.folder)
    }
}

pub struct Disk {
    folder: String,
    pieces: Arc<File>,
    table: Table,
    /// As `head` has it, with the text.
    summary: Summary,
    label: Vec<u8>,
    /// The places of pieces that aren't in the table yet.
    recent: Lists,
    /// More of them, if this is a copy that isn't complete.
    runs: Vec<Run>,
    /// Those of them that go into a new table just now, and up to where they are.
    merging: Option<(Arc<Vec<Slot>>, u64)>,
    /// What has come since the last `commit`: where the next piece goes, where each new
    /// one is, and the last ones, which aren't in the file yet.
    end: u64,
    // need_all can name pieces that the next commit may still discard.
    pending_base: Option<u64>,
    fresh: HashMap<Hash, u64>,
    buffer: Vec<u8>,
    /// What wide views have read as a whole.
    fetched: Option<Arc<Fetched>>,
    /// Whether no `head` names these files yet.
    is_copy: bool,
    /// Whether somebody is between `start_apart` and `end_apart`. Nothing else may come or write
    /// `head` meanwhile.
    is_saving: bool,
    /// Whether these are the files of another one, from `start_apart`.
    is_apart: bool,
    least_merged: usize,
    large_copy: u64,
}

fn write_head(folder: &str, summary: &Summary, label: &[u8]) -> Result<(), Error> {
    let path = format!("{folder}/head");
    let new = format!("{path}.new");
    let mut file = File::create(&new)?;
    file.write_all(&head_bytes(summary, label))?;
    file.sync_all()?;
    // Before the new name, since nothing may fail after it.
    let folder = File::open(folder)?;
    std::fs::rename(&new, &path)?;
    // This is for the new name, before the files that the old one needs go.
    if let Err(error) = folder.sync_all() {
        // A restart may find the old one or the new one, and both are right now. They wouldn't be
        // if this went on.
        panic!("{path}: {error}");
    }
    Ok(())
}

/// What was on a disk at some time. It stays as it is while others add to the disk.
#[derive(Debug)]
pub struct View {
    disk: Disk,
}

/// Where a piece is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Place(Slot);

impl Place {
    /// Each piece has another number, and all are less than the `numbers` of the view.
    pub fn number(&self) -> u64 {
        self.0.start() / LEAST_ROOM
    }

    /// The same for `get_near`.
    pub fn near(&self) -> u64 {
        self.0.place
    }
}

impl View {
    /// The same view for another thread.
    pub fn view(&self) -> View {
        self.disk.view()
    }

    /// The same for somebody who goes through most of the pieces, also with more views of this
    /// one. What was saved together is in one place, but maybe in the order of the hashes. So this
    /// has the system read a whole region when somebody needs more than a few pieces there. A disk
    /// can do only so many reads in a second, however small they are.
    pub fn wide(mut self) -> View {
        self.disk.fetched = Some(Arc::new(Fetched::new(self.disk.end)));
        self
    }

    /// Finds a piece.
    pub fn find(&self, hash: &Hash) -> Result<Option<Place>, String> {
        match self.disk.find(hash) {
            Ok(Some(slot)) => Ok(Some(Place(slot))),
            Ok(None) => Ok(None),
            Err(error) => Err(self.disk.fail(error)),
        }
    }

    pub fn read(&self, place: &Place) -> Result<Vec<u8>, String> {
        self.disk
            .read_piece(&place.0)
            .map_err(|error| self.disk.fail(error))
    }

    /// The same if somebody knows where it was once.
    pub fn find_near(&self, hash: &Hash, near: u64) -> Result<Option<Place>, String> {
        if near == 0 {
            return self.find(hash);
        }
        let slot = near_slot(hash, near);
        match self.disk.is_at(&slot, hash) {
            Ok(true) => Ok(Some(Place(slot))),
            Ok(false) => self.find(hash),
            Err(error) => Err(self.disk.fail(error)),
        }
    }

    /// A piece, if it is here.
    pub fn get(&self, hash: &Hash) -> Result<Option<Vec<u8>>, String> {
        self.disk.get(hash)
    }

    /// The same if somebody knows where it was once.
    pub fn get_near(&self, hash: &Hash, near: u64) -> Result<Option<Vec<u8>>, String> {
        self.disk.get_near(hash, near)
    }

    pub fn numbers(&self) -> u64 {
        self.disk.end / LEAST_ROOM + 1
    }
}

/// What nobody needs after `end_merge`. The files go away when this is dropped. The system then
/// frees all of their content that it has in memory, which takes about 45 ms for each GB, and so
/// nobody should hold a lock that others wait for.
pub struct Leftover {
    paths: Vec<String>,
    /// The last table, unless there are other files now.
    table: Option<Table>,
    _runs: Vec<Run>,
    /// This has many places in memory.
    _merge: Merge,
}

impl Leftover {
    /// Whether a view still reads the last table. If so, the one that drops the last such view
    /// would have to wait instead.
    pub fn is_in_use(&self) -> bool {
        match &self.table {
            Some(table) => Arc::strong_count(&table.file) > 1,
            None => false,
        }
    }
}

impl Drop for Leftover {
    fn drop(&mut self) {
        for path in &self.paths {
            // If this fails, the file is only in the way.
            let _ = std::fs::remove_file(path);
        }
    }
}

enum Switch {
    Stale,
    Restore,
    Publish,
}

/// Makes a table that has more places than the last one.
pub struct Merge {
    folder: String,
    /// The number and the buckets of the last one.
    old: (u64, u64),
    new: (u64, u64),
    entries: Arc<Vec<Slot>>,
    runs: Vec<Run>,
    /// How many pieces the new one has, and where the next one starts.
    count: u64,
    end: u64,
}

impl Merge {
    /// This can take long, and doesn't need the `Disk`.
    pub fn run(&self) -> Result<(), String> {
        // Each part of all possible keys has about as many entries.
        let parts = self.count / MOVED_AT_ONCE as u64 + 1;
        self.try_run(parts).map_err(|error| {
            // If the disk is full, others need the room.
            let _ = std::fs::remove_file(table_path(&self.folder, self.new.0));
            format!("{}: {error}", self.folder)
        })
    }

    fn try_run(&self, parts: u64) -> Result<(), Error> {
        if parts == 0 {
            return Err(Error::from(ErrorKind::InvalidInput));
        }
        let old = Table::open(&table_path(&self.folder, self.old.0), self.old.1)?;
        let new = Table::new(&table_path(&self.folder, self.new.0), self.new.1)?;
        let at_once = std::cmp::min(MANY_BUCKETS, old.buckets);
        let mut bytes = vec![0; BUCKET_SIZE * at_once as usize];
        let mut runs: Vec<Reader> = self.runs.iter().map(Reader::new).collect();
        let mut entries = Vec::new();
        let mut remaining = self.entries.as_slice();
        let mut bucket = 0;
        let mut part = 0;
        while part < parts {
            part += 1;
            let limit = layout::limit(part, parts);
            while layout::move_bucket(bucket, old.buckets, limit) {
                old.read(bucket, &mut bytes)?;
                let mut i = 0;
                while i < SLOTS * at_once as usize {
                    let slot = slot_at(&bytes, i);
                    if slot.place != 0 {
                        entries.push(slot);
                    }
                    i += 1;
                }
                bucket += at_once;
            }
            let (batch, rest) = layout::split(remaining, limit);
            entries.extend_from_slice(batch);
            remaining = rest;
            for run in &mut runs {
                run.take_below(limit, &mut entries)?;
            }
            entries.sort();
            new.add(&entries)?;
            entries.clear();
        }
        new.file.sync_all()?;
        // The name must be durable before a new head can refer to it.
        File::open(&self.folder)?.sync_all()
    }
}

fn head_bytes(summary: &Summary, label: &[u8]) -> Vec<u8> {
    layout::encode(
        (
            VERSION << 32,
            summary.pieces,
            summary.table,
            summary.count,
            summary.end,
            summary.base,
            summary.merged,
            summary.buckets,
        ),
        label,
    )
}

fn read_head(bytes: &[u8]) -> Option<(Summary, Vec<u8>)> {
    let (first, pieces, table, count, end, base, merged, stored, label) = layout::decode(bytes)?;
    let buckets = if first >> 32 < 3 {
        1u64.checked_shl(first as u32)?
    } else {
        stored
    };
    layout::table_size(buckets)?;
    Some((
        Summary {
            buckets,
            pieces,
            table,
            count,
            merged,
            end,
            base,
        },
        label,
    ))
}

/// Removes the files in a folder that `head` doesn't name, which a crash has left.
fn remove_others(folder: &str, summary: &Summary) -> Result<(), Error> {
    let pieces = format!("pieces-{}", summary.pieces);
    let table = format!("table-{}", summary.table);
    for entry in std::fs::read_dir(folder)? {
        let name = entry?.file_name();
        if let Some(name) = name.to_str() {
            let is_mine = ["pieces-", "table-", "run-"]
                .iter()
                .any(|start| name.starts_with(start));
            if layout::obsolete(is_mine, name == pieces, name == table) {
                std::fs::remove_file(format!("{folder}/{name}"))?;
            }
        }
    }
    Ok(())
}

/// The places of the pieces in a part of a file, sorted.
fn places_in(pieces: &File, start: u64, end: u64) -> Result<Vec<Slot>, Error> {
    let mut at = start;
    let mut slots = Vec::new();
    read_pieces(pieces, &mut at, end, Some(&mut slots), None)?;
    slots.sort();
    Ok(slots)
}

/// Scan without collecting slots when inspecting the whole file. On failure
/// the cursor names the first incomplete or invalid piece.
fn read_pieces(
    pieces: &File,
    at: &mut u64,
    end: u64,
    slots: Option<&mut Vec<Slot>>,
    marks: Option<&mut inspect::Marks>,
) -> Result<u64, Error> {
    scan_pieces(at, end, slots, marks, READ_SIZE, |from, size| {
        threads::read_part(pieces, from, size)
    })
}

fn scan_pieces(
    at: &mut u64,
    end: u64,
    slots: Option<&mut Vec<Slot>>,
    mut marks: Option<&mut inspect::Marks>,
    window: u64,
    read: impl Fn(u64, usize) -> Result<Vec<u8>, Error>,
) -> Result<u64, Error> {
    if *at > end || window < PREFIX as u64 {
        return Err(Error::from(ErrorKind::InvalidData));
    }
    let collect = slots.is_some();
    let mut unused = Vec::new();
    let slots = slots.unwrap_or(&mut unused);
    let mut bytes = Vec::new();
    let mut first = *at;
    let mut count = 0;
    while *at < end {
        if end - *at < PREFIX as u64 {
            return Err(Error::from(ErrorKind::InvalidData));
        }
        let mut prefix = layout::prefix_at(&bytes, first, *at);
        if prefix.is_empty() {
            let n = std::cmp::min(end - *at, window) as usize;
            bytes = read(*at, n)?;
            if bytes.len() != n {
                return Err(Error::from(ErrorKind::UnexpectedEof));
            }
            first = *at;
            prefix = layout::prefix_at(&bytes, first, *at);
        }
        let start = *at;
        if !layout::scan_one(at, end, prefix, collect, slots) {
            return Err(Error::from(ErrorKind::InvalidData));
        }
        if let Some(starts) = &mut marks {
            starts.insert(start);
        }
        count += 1;
    }
    Ok(count)
}

/// What the head in a folder says, if there is one.
fn head_in(folder: &str) -> Result<Option<(Summary, Vec<u8>)>, String> {
    let head = format!("{folder}/head");
    let fail = |error: Error| format!("{folder}: {error}");
    if !std::fs::exists(&head).map_err(fail)? {
        return Ok(None);
    }
    match read_head(&std::fs::read(&head).map_err(fail)?) {
        Some(found) => Ok(Some(found)),
        None => Err(format!("{head}: this file is damaged")),
    }
}

impl Disk {
    /// The text that came with the last `commit` to the files in a folder, if there was one.
    /// Nothing changes, and this also fails if a newer version has written them.
    pub fn label(folder: &str) -> Result<Option<Vec<u8>>, String> {
        Ok(head_in(folder)?.map(|(_, label)| label))
    }

    /// Opens the files in a folder, which it makes if there is none. Also returns the
    /// text that came with the last `commit`, if there was one.
    pub fn open(folder: &str) -> Result<(Disk, Option<Vec<u8>>), String> {
        let fail = |error: Error| format!("{folder}: {error}");
        std::fs::create_dir_all(folder).map_err(fail)?;
        let (summary, label) = match head_in(folder)? {
            Some(found) => found,
            None => return Ok((Disk::new(folder, 0, 0, false).map_err(fail)?, None)),
        };
        let pieces = open(&format!("{folder}/pieces-{}", summary.pieces)).map_err(fail)?;
        let table =
            Table::open(&table_path(folder, summary.table), summary.buckets).map_err(fail)?;
        let size = size_of(&pieces).map_err(fail)?;
        let bytes = size_of(&table.file).map_err(fail)?;
        let (from, end, trim) = layout::restart(&summary, size, bytes).ok_or_else(|| {
            if layout::table_size(summary.buckets) != Some(bytes) {
                format!("{folder}: wrong table length")
            } else {
                format!("{folder}: invalid committed piece range")
            }
        })?;
        // Parse the pending index before changing either generation. If the
        // committed records are damaged, keep all the evidence for recovery.
        let mut recent = Lists::default();
        if from < end {
            recent.add(places_in(&pieces, from, end).map_err(fail)?);
        }
        // A process can die between rename and directory sync. Make the
        // observed name durable before retiring either generation.
        File::open(folder)
            .and_then(|dir| dir.sync_all())
            .map_err(fail)?;
        if trim {
            pieces.set_len(end).map_err(fail)?;
        }
        remove_others(folder, &summary).map_err(fail)?;
        let disk = Disk {
            folder: String::from(folder),
            pieces: Arc::new(pieces),
            table,
            end: summary.end,
            summary,
            label: label.clone(),
            recent,
            runs: Vec::new(),
            merging: None,
            pending_base: None,
            fresh: HashMap::new(),
            buffer: Vec::new(),
            fetched: None,
            is_copy: false,
            is_saving: false,
            is_apart: false,
            least_merged: LEAST_MERGED,
            large_copy: LARGE_COPY,
        };
        Ok((disk, Some(label)))
    }

    /// New files, which nothing names yet.
    fn new(folder: &str, pieces: u64, table: u64, is_copy: bool) -> Result<Disk, Error> {
        let path = format!("{folder}/pieces-{pieces}");
        // Nothing has the place 0, so that much is there even without a piece.
        File::create(&path)?.set_len(STEP)?;
        let summary = Summary {
            pieces,
            table,
            buckets: FIRST_BUCKETS,
            count: 0,
            merged: STEP,
            end: STEP,
            base: STEP,
        };
        let table = Table::new(&table_path(folder, table), FIRST_BUCKETS)?;
        // As for a merge, persist both new names before publishing them.
        File::open(folder)?.sync_all()?;
        Ok(Disk {
            folder: String::from(folder),
            pieces: Arc::new(open(&path)?),
            table,
            end: summary.end,
            summary,
            label: Vec::new(),
            recent: Lists::default(),
            runs: Vec::new(),
            merging: None,
            pending_base: None,
            fresh: HashMap::new(),
            buffer: Vec::new(),
            fetched: None,
            is_copy,
            is_saving: false,
            is_apart: false,
            least_merged: LEAST_MERGED,
            large_copy: LARGE_COPY,
        })
    }

    /// How many pieces there are.
    pub fn len(&self) -> u64 {
        let merging = match &self.merging {
            Some((entries, _)) => entries.len(),
            None => 0,
        };
        let runs: u64 = self.runs.iter().map(|run| run.count).sum();
        self.summary.count + runs + (self.recent.count + merging) as u64
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// How many pieces have come since the last `commit`.
    pub fn waiting(&self) -> usize {
        self.fresh.len()
    }

    /// Takes all that is here for something that is still needed, so that the files count
    /// as large only once they have grown from here.
    pub fn need_all(&mut self) {
        self.pending_base = Some(self.end);
    }

    /// Whether the files have become much larger than when they were last copied. Then
    /// it is worth it to copy what is still needed to a new place.
    pub fn is_large(&self, spare: u64) -> bool {
        self.summary.end / 2 > self.summary.base + spare
    }

    /// How many bytes all pieces take, with those that no state needs any more.
    pub fn bytes(&self) -> u64 {
        self.summary.end
    }

    fn fail(&self, error: Error) -> String {
        format!("{}: {error}", self.folder)
    }

    // Reading.

    /// Finds a piece.
    pub fn get(&self, hash: &Hash) -> Result<Option<Vec<u8>>, String> {
        let found = match self.fresh.get(hash) {
            Some(place) => {
                let key = key_of(hash);
                self.read_piece(&Slot { key, place: *place }).map(Some)
            }
            None => self.look(hash, |slot| self.piece_at(slot, hash)),
        };
        found.map_err(|error| self.fail(error))
    }

    /// The same if somebody knows where it was once, which `recall` has said. That takes one
    /// read less if it is still there. Files that have come from a copy have other places.
    pub fn get_near(&self, hash: &Hash, near: u64) -> Result<Option<Vec<u8>>, String> {
        if near != 0 {
            match self.piece_at(&near_slot(hash, near), hash) {
                Ok(None) => (),
                Ok(found) => return Ok(found),
                Err(error) => return Err(self.fail(error)),
            }
        }
        self.get(hash)
    }

    /// Where a piece probably is, for `get_near`, or zero if that isn't in memory. This never
    /// reads anything.
    pub fn recall(&self, hash: &Hash) -> u64 {
        if let Some(place) = self.fresh.get(hash) {
            return *place;
        }
        let key = key_of(hash);
        let merging = self.merging.iter().map(|(list, _)| list);
        for list in self.recent.lists.iter().chain(merging) {
            let at = first_at(list, key);
            if at < list.len() && list[at].key == key {
                return list[at].place;
            }
        }
        0
    }

    /// Whether a piece is here.
    pub fn has(&self, hash: &Hash) -> Result<bool, String> {
        match self.find(hash) {
            Ok(found) => Ok(found.is_some()),
            Err(error) => Err(self.fail(error)),
        }
    }

    /// Whether a piece has come since the last `commit`. This never reads anything.
    pub fn is_fresh(&self, hash: &Hash) -> bool {
        self.fresh.contains_key(hash)
    }

    fn find(&self, hash: &Hash) -> Result<Option<Slot>, Error> {
        if let Some(place) = self.fresh.get(hash) {
            let key = key_of(hash);
            return Ok(Some(Slot { key, place: *place }));
        }
        self.look(hash, |slot| Ok(self.is_at(slot, hash)?.then_some(*slot)))
    }

    /// Goes through the places that a hash can have, except for what is fresh, until `take`
    /// finds something at one.
    fn look<T>(
        &self,
        hash: &Hash,
        take: impl Fn(&Slot) -> Result<Option<T>, Error>,
    ) -> Result<Option<T>, Error> {
        let key = key_of(hash);
        let merging = self.merging.iter().map(|(list, _)| list);
        for list in self.recent.lists.iter().chain(merging) {
            let mut i = first_at(list, key);
            while i < list.len() && list[i].key == key {
                if let Some(found) = take(&list[i])? {
                    return Ok(Some(found));
                }
                i += 1;
            }
        }
        for run in &self.runs {
            let mut i = run.first_at(key)?;
            while i < run.count {
                let slot = run.get(i)?;
                if slot.key != key {
                    break;
                }
                if let Some(found) = take(&slot)? {
                    return Ok(Some(found));
                }
                i += 1;
            }
        }
        self.table.look(key, take, |error| error)
    }

    /// A slot can be stale after a crash, and a hint can be wrong.
    fn is_at(&self, slot: &Slot, hash: &Hash) -> Result<bool, Error> {
        let Some(start) = layout::hint_start(slot.place, self.summary.end) else {
            return Ok(false);
        };
        self.need(slot);
        let mut bytes = [0; PREFIX];
        read_at(&self.pieces, start, &mut bytes)?;
        Ok(layout::matches(slot.place, &bytes, hash))
    }

    /// Read the prefix and the piece together, checking both size and hash.
    fn piece_at(&self, slot: &Slot, hash: &Hash) -> Result<Option<Vec<u8>>, Error> {
        let Some(start) = layout::hint_start(slot.place, self.summary.end) else {
            return Ok(None);
        };
        self.need(slot);
        let size = PREFIX + slot.size();
        let first = self.first_with(start, size);
        let at = (start - first) as usize;
        let mut bytes = vec![0; at + size];
        read_at(&self.pieces, first, &mut bytes)?;
        Ok(layout::extract(bytes, at, slot.place, hash))
    }

    /// Where to start to read a piece, so that the system has those before it in memory after
    /// that, if they are likely to be next.
    fn first_with(&self, start: u64, size: usize) -> u64 {
        let copied = self.summary.base;
        if copied < self.large_copy || start >= copied || self.fetched.is_some() {
            return start;
        }
        let end = (start + size as u64).div_ceil(PAGE) * PAGE;
        std::cmp::min(start, end.saturating_sub(TOGETHER))
    }

    fn read_piece(&self, slot: &Slot) -> Result<Vec<u8>, Error> {
        let start = slot.start() + PREFIX as u64;
        let mut piece = vec![0; slot.size()];
        let written = self.end - self.buffer.len() as u64;
        if start >= written {
            let at = (start - written) as usize;
            piece.copy_from_slice(&self.buffer[at..at + slot.size()]);
        } else {
            read_at(&self.pieces, start, &mut piece)?;
        }
        Ok(piece)
    }

    /// Says that somebody is about to read a piece.
    fn need(&self, slot: &Slot) {
        if let Some(fetched) = &self.fetched {
            fetched.need(&self.pieces, self.end, slot.start());
        }
    }

    // Writing.

    /// Adds a piece that isn't here yet. It only lasts after the next `commit`. Returns where
    /// it is, for `get_near`.
    pub fn add(&mut self, hash: &Hash, piece: &[u8]) -> Result<u64, String> {
        let place = self.append(hash, piece)?;
        self.fresh.insert(*hash, place);
        self.make_room()?;
        Ok(place)
    }

    /// The same for a piece that is here already, so that it is near what comes now too. Only
    /// `get_near` ever finds this one.
    pub fn add_again(&mut self, hash: &Hash, piece: &[u8]) -> Result<u64, String> {
        let place = self.append(hash, piece)?;
        self.make_room()?;
        Ok(place)
    }

    fn append(&mut self, hash: &Hash, piece: &[u8]) -> Result<u64, String> {
        if piece.len() > MAX_SIZE {
            return Err(format!("{}: a piece is too large", self.folder));
        }
        if self.is_saving {
            return Err(format!("{}: somebody else saves something", self.folder));
        }
        let place = layout::position(self.end, piece.len() as u64).ok_or_else(|| {
            format!(
                "{}: invalid piece position at byte {}",
                self.folder, self.end
            )
        })?;
        self.buffer
            .extend_from_slice(&(piece.len() as u32).to_le_bytes());
        self.buffer.extend_from_slice(hash);
        self.buffer.extend_from_slice(piece);
        self.end += (PREFIX + piece.len()) as u64;
        while self.end % STEP != 0 {
            self.buffer.push(0);
            self.end += 1;
        }
        Ok(place)
    }

    fn make_room(&mut self) -> Result<(), String> {
        if self.buffer.len() >= BUFFER_SIZE {
            self.flush()?;
        }
        // A copy needs no `commit` before the end, so it has to make room itself.
        if self.is_copy && self.fresh.len() >= self.least_merged {
            self.flush()?;
            self.summary.end = self.end;
            self.freeze();
            if self.recent.count >= LISTS_IN_RUN * self.least_merged {
                self.end_run()?;
            }
        }
        Ok(())
    }

    /// Writes the places in memory to a file of their own.
    fn end_run(&mut self) -> Result<(), String> {
        let (number, index) = (self.summary.pieces, self.runs.len());
        let path = format!("{}/run-{number}-{index}", self.folder);
        let entries = self.recent.take();
        match Run::new(path, &entries) {
            Ok(run) => {
                self.runs.push(run);
                Ok(())
            }
            Err(error) => {
                self.recent.add(entries);
                Err(self.fail(error))
            }
        }
    }

    /// Writes all pieces to the file, from where the computer brings them to the disk at
    /// some time.
    pub fn flush(&mut self) -> Result<(), String> {
        let start = self.end - self.buffer.len() as u64;
        write_at(&self.pieces, start, &self.buffer).map_err(|error| self.fail(error))?;
        self.buffer.clear();
        Ok(())
    }

    /// The file with the pieces. If somebody syncs it after a `flush`, the next `commit`
    /// takes less time.
    pub fn path(&self) -> String {
        format!("{}/pieces-{}", self.folder, self.summary.pieces)
    }

    /// Forgets what has come since the last `commit`.
    pub fn forget(&mut self) {
        self.pending_base = None;
        self.end = self.summary.end;
        self.fresh.clear();
        self.buffer.clear();
    }

    /// Makes everything so far last, with a text that says what it is. If this fails,
    /// nothing has come since the last `commit`.
    pub fn commit(&mut self, label: &[u8]) -> Result<(), String> {
        if self.is_saving {
            return Err(format!("{}: somebody else saves something", self.folder));
        }
        let result = self.try_commit(label);
        if result.is_err() {
            self.forget();
        }
        result
    }

    fn try_commit(&mut self, label: &[u8]) -> Result<(), String> {
        self.flush()?;
        // A failed background save may have written more than this retry.
        let size = size_of(&self.pieces).map_err(|e| self.fail(e))?;
        if layout::recovery_end(self.summary.merged, self.end, size).is_none() {
            return Err(format!(
                "{}: invalid piece range before commit",
                self.folder
            ));
        }
        if size > self.end {
            self.pieces.set_len(self.end).map_err(|e| self.fail(e))?;
        }
        self.pieces.sync_all().map_err(|e| self.fail(e))?;
        let mut summary = self.summary.clone();
        summary.end = self.end;
        if let Some(base) = self.pending_base.take() {
            summary.base = base;
        }
        let full = self.recent.count + self.fresh.len() >= 2 * self.most_recent();
        if full && self.merging.is_none() && !self.is_apart {
            // Build the table on a private view. settle publishes the new
            // table and the label together. If it fails the old head and
            // its in-memory index still agree.
            let mut next = self.view().disk;
            next.summary = summary;
            next.end = self.end;
            next.label = label.to_vec();
            next.fresh = std::mem::take(&mut self.fresh);
            next.freeze();
            next.settle()?;
            *self = next;
        } else {
            write_head(&self.folder, &summary, label).map_err(|e| self.fail(e))?;
            self.summary = summary;
            self.label = label.to_vec();
            self.is_copy = false;
            self.freeze();
        }
        Ok(())
    }

    /// The same files for somebody else, who adds pieces and commits them, while others read
    /// here. The result has to go to `end_apart`. Until then, nothing else may come, and the
    /// table stays as it is.
    pub fn start_apart(&mut self) -> Result<Disk, String> {
        if self.is_saving {
            return Err(format!("{}: somebody else saves something", self.folder));
        }
        self.flush()?;
        let mut other = self.view().disk;
        other.label = self.label.clone();
        other.fresh = self.fresh.clone();
        other.pending_base = self.pending_base;
        other.end = self.end;
        other.is_copy = self.is_copy;
        other.is_apart = true;
        self.is_saving = true;
        Ok(other)
    }

    /// Ends what `start_apart` has begun, with what it has returned if a `commit` there has
    /// worked. If not, nothing has come since the last `commit` here.
    pub fn end_apart(&mut self, committed: Option<Disk>) {
        self.is_saving = false;
        let other = match committed {
            Some(other) => other,
            None => return self.forget(),
        };
        self.fresh.clear();
        self.end = other.end;
        self.pending_base = None;
        self.summary = other.summary;
        self.label = other.label;
        self.recent = other.recent;
        self.is_copy = other.is_copy;
        // A merge that wanted to end meanwhile has given its places back.
        if layout::give_back(self.merging.is_some(), other.merging.is_some())
            && let Some((entries, _)) = other.merging
        {
            self.recent.add(entries.to_vec());
        }
    }

    /// Whether somebody is between `start_apart` and `end_apart`. `end_merge` and `replace`
    /// have to wait for that.
    pub fn is_saving(&self) -> bool {
        self.is_saving
    }

    /// The pieces since the last `commit` are like the others from now on.
    fn freeze(&mut self) {
        let mut entries = Vec::with_capacity(self.fresh.len());
        for (hash, place) in &self.fresh {
            entries.push(Slot {
                key: key_of(hash),
                place: *place,
            });
        }
        self.fresh.clear();
        entries.sort();
        self.recent.add(entries);
    }

    // Tables.

    /// How many places are in memory until they go into a new table.
    fn most_recent(&self) -> usize {
        let share = (self.summary.count / SHARE) as usize;
        share.clamp(self.least_merged, MOST_MERGED)
    }

    /// Starts to make a new table if many places are in memory and nobody does that yet.
    /// The result has to go to `end_merge`.
    pub fn start_merge(&mut self) -> Option<Merge> {
        if !layout::may_merge(
            self.is_saving,
            self.is_apart,
            self.merging.is_some(),
            self.recent.count,
            self.most_recent(),
        ) {
            return None;
        }
        Some(self.merge())
    }

    fn merge(&mut self) -> Merge {
        let entries = Arc::new(self.recent.take());
        let count = self.len() + entries.len() as u64;
        self.merging = Some((Arc::clone(&entries), self.summary.end));
        Merge {
            folder: self.folder.clone(),
            old: (self.summary.table, self.summary.buckets),
            new: (self.summary.table + 1, buckets_for(count)),
            entries,
            runs: self.runs.clone(),
            count,
            end: self.summary.end,
        }
    }

    /// Goes over to the new table, if it has worked. What comes back should be dropped later.
    pub fn end_merge(
        &mut self,
        merge: Merge,
        result: Result<(), String>,
    ) -> Result<Leftover, String> {
        let (owner, captured) = match &self.merging {
            Some((entries, end)) => (Arc::ptr_eq(entries, &merge.entries), *end),
            None => (false, 0),
        };
        let result = match layout::decide(owner, self.is_saving, result.is_ok()) {
            Switch::Stale => {
                // A replacement can leave a worker behind. After reopening,
                // even the name of its output may already be in use again.
                let mut paths = Vec::new();
                if layout::retire(self.folder == merge.folder, self.summary.table, merge.new.0) {
                    paths.push(table_path(&merge.folder, merge.new.0));
                }
                return Ok(Leftover {
                    paths,
                    table: None,
                    _runs: Vec::new(),
                    _merge: merge,
                });
            }
            Switch::Restore => Err(match result {
                Err(problem) => problem,
                Ok(()) => format!("{}: somebody saves something", self.folder),
            }),
            Switch::Publish => self
                .use_table(&merge, captured)
                .map_err(|error| self.fail(error)),
        };
        self.merging = None;
        match result {
            Ok(table) => {
                let runs = std::mem::take(&mut self.runs);
                let mut paths = vec![table_path(&self.folder, merge.old.0)];
                paths.extend(runs.iter().map(|run| run.path.clone()));
                Ok(Leftover {
                    paths,
                    table: Some(table),
                    _runs: runs,
                    _merge: merge,
                })
            }
            Err(problem) => {
                self.recent.add(merge.entries.to_vec());
                Err(problem)
            }
        }
    }

    /// Returns the last table.
    fn use_table(&mut self, merge: &Merge, captured: u64) -> Result<Table, Error> {
        let next = layout::next_index(
            &self.summary,
            merge.old,
            merge.new,
            merge.count,
            merge.end,
            captured,
        )
        .ok_or_else(|| Error::from(ErrorKind::InvalidData))?;
        let table = Table::open(&table_path(&self.folder, next.table), next.buckets)?;
        if layout::restart(&next, size_of(&self.pieces)?, size_of(&table.file)?).is_none() {
            return Err(Error::from(ErrorKind::InvalidData));
        }
        if !self.is_copy {
            write_head(&self.folder, &next, &self.label)?;
        }
        self.summary = next;
        Ok(std::mem::replace(&mut self.table, table))
    }

    fn remove_runs(&mut self) {
        for run in self.runs.drain(..) {
            let _ = std::fs::remove_file(&run.path);
        }
    }

    /// Makes a new table at once.
    fn settle(&mut self) -> Result<(), String> {
        let merge = self.merge();
        let result = merge.run();
        self.end_merge(merge, result).map(drop)
    }

    // Copies.

    /// What is here, without what has come since the last `commit`.
    pub fn view(&self) -> View {
        let disk = Disk {
            folder: self.folder.clone(),
            pieces: Arc::clone(&self.pieces),
            table: self.table.clone(),
            end: self.summary.end,
            summary: self.summary.clone(),
            label: Vec::new(),
            recent: self.recent.clone(),
            runs: self.runs.clone(),
            merging: self.merging.clone(),
            pending_base: None,
            fresh: HashMap::new(),
            buffer: Vec::new(),
            fetched: self.fetched.clone(),
            is_copy: false,
            is_saving: false,
            is_apart: false,
            least_merged: self.least_merged,
            large_copy: self.large_copy,
        };
        View { disk }
    }

    /// New files beside these, for a copy of what is still needed. `replace` has to put
    /// them in the place of the old ones, or else `remove` has to remove them.
    pub fn start_copy(&self) -> Result<Disk, String> {
        let (pieces, table) = (self.summary.pieces + 1, self.summary.table + COPY_GAP);
        Disk::new(&self.folder, pieces, table, true).map_err(|error| self.fail(error))
    }

    /// Does most of the work of `replace` for a copy, so that this takes little time later.
    pub fn prepare(&mut self) -> Result<(), String> {
        self.flush()?;
        self.pieces.sync_all().map_err(|error| self.fail(error))?;
        self.summary.end = self.end;
        self.freeze();
        if !self.runs.is_empty() || self.recent.count >= self.most_recent() {
            return self.settle();
        }
        Ok(())
    }

    /// Makes a copy last. After a restart, it is what is there. Until `replace`, the old files
    /// stay in use, and nobody may save anything to them. This waits for the disk, and needs
    /// only the copy.
    pub fn finish(&mut self, label: &[u8]) -> Result<(), String> {
        if !self.runs.is_empty() {
            self.prepare()?;
        }
        self.need_all();
        self.commit(label)
    }

    /// Puts a copy that has come to its end in the place of these files, and returns them.
    /// Somebody should remove them.
    pub fn replace(&mut self, copy: Disk) -> Result<Disk, String> {
        if copy.is_copy {
            copy.remove();
            return Err(format!("{}: the copy isn't complete", self.folder));
        }
        if self.is_saving {
            return Err(format!("{}: somebody else saves something", self.folder));
        }
        Ok(std::mem::replace(self, copy))
    }

    /// Whether these are new files that no restart would find.
    pub fn is_copy(&self) -> bool {
        self.is_copy
    }

    /// Removes the files. This can take some time if they are large.
    pub fn remove(mut self) {
        self.remove_runs();
        let _ = std::fs::remove_file(self.path());
        let _ = std::fs::remove_file(table_path(&self.folder, self.summary.table));
    }
}

#[cfg(test)]
mod tests {
    mod cuts;
    mod lookup;
    mod migration;
    mod placement;
    mod positions;
    mod recovery;
    mod switching;
    mod tail;

    use super::*;

    fn folder(name: &str) -> String {
        let place = std::env::temp_dir().join(format!("eth-rattle-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&place);
        String::from(place.to_str().unwrap())
    }

    /// Numbers that look random, as the bytes of a hash.
    fn hash(number: u64) -> Hash {
        let mut out = [0; 32];
        let mut state = number.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x1234_5678;
        for part in out.chunks_mut(8) {
            state ^= state >> 30;
            state = state.wrapping_mul(0xbf58_476d_1ce4_e5b9);
            state ^= state >> 27;
            part.copy_from_slice(&state.to_le_bytes());
        }
        out
    }

    fn piece(number: u64) -> Vec<u8> {
        vec![number as u8; number as usize % 700]
    }

    fn check(disk: &Disk, from: u64, to: u64) {
        for number in from..to {
            assert_eq!(disk.get(&hash(number)).unwrap(), Some(piece(number)));
        }
        assert_eq!(disk.get(&hash(to)).unwrap(), None);
    }

    /// A state can have no pieces at all.
    #[test]
    fn opens_without_pieces() {
        let place = folder("no-pieces");
        for _ in 0..2 {
            let (mut disk, _) = Disk::open(&place).unwrap();
            check(&disk, 0, 0);
            disk.commit(b"none").unwrap();
        }
        let (mut disk, label) = Disk::open(&place).unwrap();
        assert_eq!(label.as_deref(), Some(b"none".as_slice()));
        for number in 0..100 {
            disk.add(&hash(number), &piece(number)).unwrap();
        }
        disk.commit(b"some").unwrap();
        drop(disk);
        check(&Disk::open(&place).unwrap().0, 0, 100);
        std::fs::remove_dir_all(&place).unwrap();
    }

    #[test]
    fn extracts_only_a_complete_matching_piece() {
        let hash = [7; 32];
        let place = (3 << 24) | 4;
        for at in [0, 1, 63, 4095] {
            let mut bytes = vec![0xab; at];
            bytes.extend_from_slice(&4u32.to_le_bytes());
            bytes.extend_from_slice(&hash);
            bytes.extend_from_slice(b"node");
            assert_eq!(
                layout::extract(bytes.clone(), at, place, &hash),
                Some(b"node".to_vec())
            );
            assert_eq!(
                layout::extract(bytes.clone(), usize::MAX, place, &hash),
                None
            );
            for i in 0..36 {
                bytes[at + i] ^= 1;
                assert_eq!(layout::extract(bytes.clone(), at, place, &hash), None);
                bytes[at + i] ^= 1;
            }
            bytes.push(1);
            assert_eq!(layout::extract(bytes.clone(), at, place, &hash), None);
            bytes.truncate(at + 39);
            assert_eq!(layout::extract(bytes, at, place, &hash), None);
        }
    }

    /// Somebody who knows where a piece was gets it, also if it isn't there any more.
    #[test]
    fn knows_where_pieces_are() {
        let folder = folder("disk-near");
        let (mut disk, _) = Disk::open(&folder).unwrap();
        disk.least_merged = 1000;
        assert_eq!(disk.recall(&hash(1)), 0);
        add(&mut disk, 0, 500);
        let first = disk.recall(&hash(7));
        assert_eq!(disk.get_near(&hash(7), first).unwrap(), Some(piece(7)));
        disk.commit(b"").unwrap();
        assert_eq!(disk.recall(&hash(7)), first);
        let view = disk.view();
        let place = view.find_near(&hash(7), first).unwrap().unwrap();
        assert_eq!(
            (place.near(), view.read(&place).unwrap()),
            (first, piece(7))
        );

        // Wrong places, also behind the end, and those of others.
        let last = disk.recall(&hash(499));
        for near in [
            0,
            1,
            1 << 24,
            // Right offset and hash, wrong size. All still fit in the file.
            first - 1,
            first + 1,
            first + 256,
            first - 7,
            last,
            last + 1,
            last + (1 << 24),
            1 << 60,
            u64::MAX,
        ] {
            assert_eq!(disk.get_near(&hash(7), near).unwrap(), Some(piece(7)));
            assert_eq!(view.get_near(&hash(7), near).unwrap(), Some(piece(7)));
            assert_eq!(view.find_near(&hash(7), near).unwrap(), Some(place));
            assert_eq!(disk.get_near(&hash(500), near).unwrap(), None);
        }

        // Once it is only in the table, nobody knows it without a read.
        add(&mut disk, 500, 3000);
        disk.commit(b"").unwrap();
        disk.settle().unwrap();
        assert_eq!(disk.recall(&hash(7)), 0);
        assert_eq!(disk.get_near(&hash(7), first).unwrap(), Some(piece(7)));

        // Files from before version 4 differ in nothing else.
        drop((disk, view));
        let head = format!("{folder}/head");
        let mut bytes = std::fs::read(&head).unwrap();
        assert_eq!(u64_at(&bytes, 0), VERSION << 32);
        put_u64(&mut bytes, 0, 3 << 32);
        std::fs::write(&head, &bytes).unwrap();
        let (mut disk, _) = Disk::open(&folder).unwrap();
        check(&disk, 0, 3000);
        add(&mut disk, 3000, 3001);
        disk.commit(b"").unwrap();
        assert_eq!(u64_at(&std::fs::read(&head).unwrap(), 0), VERSION << 32);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn wrong_size_at_an_extra_copy() {
        let folder = folder("disk-near-copy");
        let (mut disk, _) = Disk::open(&folder).unwrap();
        let name = hash(5);
        let first = disk.add(&name, b"first").unwrap();
        let copy = disk.add_again(&name, b"first").unwrap();
        disk.commit(b"").unwrap();
        disk.settle().unwrap();

        // Only the first copy is indexed. A good hint still finds the other one.
        let view = disk.view();
        let indexed = view.find(&name).unwrap().unwrap();
        assert_eq!(indexed.near(), first);
        let extra = view.find_near(&name, copy).unwrap().unwrap();
        assert_eq!(extra.near(), copy);
        for near in [copy + 1, copy - 1, copy - 5] {
            assert_eq!(view.find_near(&name, near).unwrap(), Some(indexed));
            assert_eq!(view.get_near(&name, near).unwrap(), Some(b"first".to_vec()));
            assert_eq!(disk.get_near(&name, near).unwrap(), Some(b"first".to_vec()));
        }

        // A failed read must still be reported, even with an indexed copy.
        disk.pieces.set_len(extra.0.start()).unwrap();
        assert!(disk.get_near(&name, copy).is_err());
        assert!(view.find_near(&name, copy).is_err());
        std::fs::remove_dir_all(folder).unwrap();
    }

    /// Others can read everything while somebody saves it, but nothing else changes.
    #[test]
    fn commits_in_two_parts() {
        let folder = folder("disk-parts");
        let (mut disk, _) = Disk::open(&folder).unwrap();
        disk.least_merged = 100;
        for number in 0..200 {
            disk.add(&hash(number), &piece(number)).unwrap();
        }
        disk.commit(b"first").unwrap();
        for number in 200..350 {
            disk.add(&hash(number), &piece(number)).unwrap();
        }
        disk.commit(b"second").unwrap();
        let merge = disk.start_merge().unwrap();

        // Some of these are in the file already, and the last ones aren't.
        for number in 350..5000 {
            disk.add(&hash(number), &piece(number)).unwrap();
        }
        assert!(!disk.buffer.is_empty());
        assert!(disk.end - disk.buffer.len() as u64 > disk.summary.end);
        let mut other = disk.start_apart().unwrap();
        assert!(disk.add(&hash(6000), b"").is_err());
        assert!(disk.commit(b"other").is_err() && disk.start_apart().is_err());
        let copy = disk.start_copy().unwrap();
        assert!(disk.replace(copy).is_err());
        let result = merge.run();
        assert!(disk.end_merge(merge, result).is_err());
        check(&disk, 0, 5000);
        let label = || {
            read_head(&std::fs::read(format!("{folder}/head")).unwrap())
                .unwrap()
                .1
        };
        assert_eq!(label(), b"second");
        for number in 5000..6000 {
            other.add(&hash(number), &piece(number)).unwrap();
        }
        check(&other, 0, 6000);
        other.commit(b"third").unwrap();
        assert_eq!(label(), b"third");
        // This one doesn't know of the others yet.
        check(&disk, 0, 5000);
        assert!(!disk.has(&hash(5000)).unwrap());
        assert!(disk.start_merge().is_none());
        disk.end_apart(Some(other));
        check(&disk, 0, 6000);
        disk.settle().unwrap();
        check(&disk, 0, 6000);

        // While a merge goes on, and one that fails.
        for number in 6000..7000 {
            disk.add(&hash(number), &piece(number)).unwrap();
        }
        let mut other = disk.start_apart().unwrap();
        other.commit(b"fourth").unwrap();
        disk.end_apart(Some(other));
        let merge = disk.start_merge().unwrap();
        let mut other = disk.start_apart().unwrap();
        for number in 7000..8000 {
            other.add(&hash(number), &piece(number)).unwrap();
        }
        let folder_2 = format!("{folder}/nothing");
        let right = std::mem::replace(&mut other.folder, folder_2);
        assert!(other.commit(b"fifth").is_err());
        check(&other, 0, 7000);
        other.folder = right;
        disk.end_apart(None);
        check(&disk, 0, 7000);
        assert!(!disk.has(&hash(7000)).unwrap());
        let result = merge.run();
        disk.end_merge(merge, result).unwrap();
        check(&disk, 0, 7000);
        disk.add(&hash(7000), &piece(7000)).unwrap();
        disk.commit(b"fifth").unwrap();
        drop(disk);
        let (disk, label) = Disk::open(&folder).unwrap();
        assert_eq!(label.unwrap(), b"fifth");
        check(&disk, 0, 7001);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn pieces_last() {
        let folder = folder("disk-last");
        let (mut disk, label) = Disk::open(&folder).unwrap();
        assert_eq!(label, None);
        // This makes the table grow a few times.
        let mut done = 0;
        for size in [10, 3000, 1, 60_000, 500] {
            for number in done..done + size {
                assert!(!disk.has(&hash(number)).unwrap());
                disk.add(&hash(number), &piece(number)).unwrap();
                assert!(disk.has(&hash(number)).unwrap());
            }
            done += size;
            disk.commit(format!("up to {done}").as_bytes()).unwrap();
        }
        check(&disk, 0, done);
        disk.settle().unwrap();
        check(&disk, 0, done);
        assert!(disk.summary.buckets > FIRST_BUCKETS);

        // What isn't committed is gone after a restart, and can come again.
        disk.add(&hash(done), &piece(5)).unwrap();
        drop(disk);
        let (mut disk, label) = Disk::open(&folder).unwrap();
        assert_eq!(label.unwrap(), format!("up to {done}").into_bytes());
        check(&disk, 0, done);
        disk.add(&hash(done), &piece(done)).unwrap();
        disk.commit(b"more").unwrap();
        check(&disk, 0, done + 1);

        // A copy of only some.
        let mut copy = disk.start_copy().unwrap();
        for number in 100..200 {
            copy.add(&hash(number), &piece(number)).unwrap();
        }
        let view = disk.view();
        copy.finish(b"fewer").unwrap();
        // The old files stay as they are for now.
        check(&disk, 0, done + 1);
        disk.replace(copy).unwrap().remove();
        check(&disk, 100, 200);
        assert_eq!(disk.len(), 100);
        check(&view.disk, 0, done + 1);
        drop(disk);
        let (disk, label) = Disk::open(&folder).unwrap();
        assert_eq!(label.unwrap(), b"fewer");
        check(&disk, 100, 200);
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 3);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    fn add(disk: &mut Disk, from: u64, to: u64) {
        for number in from..to {
            assert!(!disk.has(&hash(number)).unwrap());
            disk.add(&hash(number), &piece(number)).unwrap();
            assert_eq!(disk.get(&hash(number)).unwrap(), Some(piece(number)));
        }
    }

    fn open_again(disk: Disk) -> Disk {
        let folder = disk.folder.clone();
        drop(disk);
        let mut disk = Disk::open(&folder).unwrap().0;
        disk.least_merged = 1000;
        disk
    }

    /// Commits leave the table alone. A new one is made beside them.
    #[test]
    fn makes_new_tables() {
        let folder = folder("disk-tables");
        let count = || std::fs::read_dir(&folder).unwrap().count();
        let (mut disk, _) = Disk::open(&folder).unwrap();
        disk.least_merged = 1000;
        let empty = std::fs::read(table_path(&folder, 0)).unwrap();
        for i in 0..4 {
            add(&mut disk, i * 300, (i + 1) * 300);
            assert!(i == 0 || disk.start_merge().is_none());
            disk.commit(b"few").unwrap();
            check(&disk, 0, (i + 1) * 300);
        }
        assert_eq!(disk.recent.lists.len(), 1);
        assert_eq!(std::fs::read(table_path(&folder, 0)).unwrap(), empty);
        disk = open_again(disk);
        check(&disk, 0, 1200);
        assert_eq!((disk.len(), disk.summary.count), (1200, 0));

        // More comes, lasts and is forgotten meanwhile.
        let merge = disk.start_merge().unwrap();
        assert!(disk.start_merge().is_none());
        check(&disk, 0, 1200);
        add(&mut disk, 1200, 1500);
        disk.commit(b"more").unwrap();
        merge.run().unwrap();
        add(&mut disk, 1500, 1600);
        disk.forget();
        disk.end_merge(merge, Ok(())).unwrap();
        check(&disk, 0, 1500);
        assert_eq!((disk.len(), disk.summary.count), (1500, 1200));
        assert_eq!(disk.summary.table, 1);
        disk = open_again(disk);
        check(&disk, 0, 1500);
        assert_eq!((disk.len(), disk.recent.count, count()), (1500, 300, 3));

        // One that fails, and one that a crash ends.
        add(&mut disk, 1500, 3000);
        disk.commit(b"more").unwrap();
        let merge = disk.start_merge().unwrap();
        assert!(disk.end_merge(merge, Err(String::new())).is_err());
        check(&disk, 0, 3000);
        disk.start_merge().unwrap().run().unwrap();
        assert_eq!(count(), 4);
        disk = open_again(disk);
        check(&disk, 0, 3000);
        assert_eq!((disk.recent.count, count()), (1800, 3));

        // If nobody makes new tables, it does so itself.
        add(&mut disk, 3000, 3400);
        disk.commit(b"more").unwrap();
        assert_eq!((disk.recent.count, disk.summary.count), (0, 3400));
        add(&mut disk, 3400, 50_500);
        disk.commit(b"many").unwrap();
        assert!(disk.recent.count == 0 && disk.summary.buckets > FIRST_BUCKETS);
        check(&disk, 0, 50_500);
        disk = open_again(disk);
        check(&disk, 0, 50_500);
        assert_eq!(
            (disk.len(), disk.summary.count, count()),
            (50_500, 50_500, 3)
        );

        // A copy with many pieces, also after a crash in the middle.
        for is_complete in [false, true] {
            let mut copy = disk.start_copy().unwrap();
            copy.least_merged = 300;
            add(&mut copy, 2000, 19_700);
            assert_eq!((copy.runs.len(), copy.summary.count), (3, 0));
            assert_eq!(copy.len(), 17_700 - copy.waiting() as u64);
            check(&copy, 2000, 19_700);
            assert_eq!(count(), 8);
            if is_complete {
                // There is a new table of the old files meanwhile.
                add(&mut disk, 50_500, 60_000);
                disk.commit(b"more").unwrap();
                let merge = disk.start_merge().unwrap();
                merge.run().unwrap();
                // The next table can't be made at first.
                let next = table_path(&folder, copy.summary.table + 1);
                std::fs::create_dir(&next).unwrap();
                assert!(copy.prepare().is_err());
                assert_eq!((copy.runs.len(), copy.len()), (3, 17_700));
                check(&copy, 2000, 19_700);
                std::fs::remove_dir(&next).unwrap();
                copy.prepare().unwrap();
                assert!(copy.runs.is_empty() && copy.recent.count < copy.most_recent());
                check(&copy, 2000, 19_700);
                copy.finish(b"fewer").unwrap();
                disk.replace(copy).unwrap().remove();
                disk.end_merge(merge, Ok(())).unwrap();
                check(&disk, 2000, 19_700);
                assert_eq!(count(), 3);
            }
            disk = open_again(disk);
            assert_eq!(count(), 3);
        }
        check(&disk, 2000, 19_700);
        assert_eq!(disk.len(), 17_700);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// Whoever reads a piece of a large copy with those before it still gets just that piece.
    #[test]
    fn reads_together_with_those_before() {
        let folder = folder("disk-together");
        let (mut disk, _) = Disk::open(&folder).unwrap();
        let bytes = |number: u64| match number % 40 {
            0 => vec![number as u8; 2 * TOGETHER as usize + number as usize],
            _ => piece(number),
        };
        let mut places = Vec::new();
        for number in 0..500 {
            if number == 400 {
                disk.need_all();
            }
            places.push(disk.add(&hash(number), &bytes(number)).unwrap());
        }
        disk.commit(b"").unwrap();
        assert_eq!(disk.first_with(100 * PAGE + 16, 100), 100 * PAGE + 16);
        disk.large_copy = 0;
        assert_eq!(disk.first_with(100 * PAGE + 16, 100), 97 * PAGE);
        assert_eq!(disk.first_with(100 * PAGE + 16, PAGE as usize), 98 * PAGE);
        let large = disk.first_with(100 * PAGE + 16, TOGETHER as usize);
        assert_eq!(large, 100 * PAGE + 16);
        assert_eq!(disk.first_with(STEP, 100), 0);
        let copied = disk.summary.base;
        assert_eq!(disk.first_with(copied, 100), copied);
        for view in [disk.view(), disk.view().wide()] {
            for (number, near) in (0..500).zip(&places) {
                let found = view.get_near(&hash(number), *near).unwrap();
                assert_eq!(found, Some(bytes(number)));
                assert_eq!(view.get(&hash(number)).unwrap(), found);
                assert_eq!(view.get_near(&hash(number + 500), *near).unwrap(), None);
            }
        }
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// A wide view reads the same as others, also pieces that are in two regions of the file, or
    /// larger than one.
    #[test]
    fn wide_views_read_the_same() {
        let folder = folder("disk-wide");
        let (mut disk, _) = Disk::open(&folder).unwrap();
        let size = |number: u64| match number % 50 {
            0 => REGION_SIZE as usize + number as usize,
            _ => number as usize * 37 % 9000,
        };
        let count = 600;
        for number in 0..count {
            let bytes = vec![number as u8; size(number)];
            let near = disk.add(&hash(number), &bytes).unwrap();
            assert_eq!(near, disk.recall(&hash(number)));
        }
        disk.commit(b"").unwrap();
        let view = disk.view().wide();
        let others = [view.view(), view.view()];
        std::thread::scope(|scope| {
            for (view, step) in others.iter().zip([1, 7]) {
                scope.spawn(move || {
                    for i in 0..count {
                        let number = i * step % count;
                        let place = view.find_near(&hash(number), 0).unwrap().unwrap();
                        let bytes = vec![number as u8; size(number)];
                        assert_eq!(view.read(&place).unwrap(), bytes);
                        let found = view.get_near(&hash(number), place.near()).unwrap();
                        assert_eq!(found, Some(bytes));
                    }
                });
            }
        });
        // Every region was read once, except for one that a large piece fills.
        let fetched = view.disk.fetched.as_ref().unwrap();
        let regions = disk.bytes() / REGION_SIZE + 1;
        assert_eq!(fetched.all.len() as u64, regions);
        let read = fetched.all.iter();
        let read = read.filter(|it| it.load(Ordering::Relaxed) != 0).count() as u64;
        assert!(2 * read > regions, "{read} of {regions}");
        let count_read = fetched.count.load(Ordering::Relaxed);
        assert_eq!(count_read, read + 1);
        // After enough others, a region is read again.
        fetched.count.fetch_add(REGIONS_KEPT, Ordering::Relaxed);
        for number in 1..=NEEDED {
            assert_eq!(
                fetched.count.load(Ordering::Relaxed),
                count_read + REGIONS_KEPT
            );
            assert!(view.find_near(&hash(number), 0).unwrap().is_some());
        }
        assert!(fetched.count.load(Ordering::Relaxed) > count_read + REGIONS_KEPT);
        assert_eq!(view.find_near(&hash(count), 0).unwrap(), None);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// Large files that nobody needs any more don't go while somebody holds the disk.
    #[test]
    fn an_old_table_goes_after_the_merge() {
        let folder = folder("disk-leftover");
        let (mut disk, _) = Disk::open(&folder).unwrap();
        disk.least_merged = 1000;
        for number in 0..1000 {
            disk.add(&hash(number), &piece(number)).unwrap();
        }
        disk.commit(b"").unwrap();
        let old = table_path(&folder, disk.summary.table);
        let view = disk.view();
        let merge = disk.start_merge().unwrap();
        let result = merge.run();
        let leftover = disk.end_merge(merge, result).unwrap();
        let new = table_path(&folder, disk.summary.table);
        assert_ne!(old, new);
        let is_there = |path: &str| std::path::Path::new(path).exists();
        assert!(is_there(&old) && is_there(&new));
        assert!(leftover.is_in_use());
        check(&view.disk, 0, 1000);
        check(&disk, 0, 1000);
        drop(view);
        assert!(!leftover.is_in_use());
        drop(leftover);
        assert!(!is_there(&old) && is_there(&new));
        check(&disk, 0, 1000);

        // If there are other files by then, the new table goes.
        for number in 1000..2000 {
            disk.add(&hash(number), &piece(number)).unwrap();
        }
        disk.commit(b"").unwrap();
        let merge = disk.start_merge().unwrap();
        let result = merge.run();
        let unused = table_path(&folder, merge.new.0);
        let mut copy = disk.start_copy().unwrap();
        add(&mut copy, 0, 2000);
        copy.finish(b"copy").unwrap();
        let retired = disk.replace(copy).unwrap();
        let leftover = disk.end_merge(merge, result).unwrap();
        assert!(is_there(&unused) && !leftover.is_in_use());
        drop(leftover);
        assert!(!is_there(&unused) && is_there(&new));
        retired.remove();
        let current = table_path(&folder, disk.summary.table);

        // If the client ends before the old one has gone, the next start removes it.
        std::fs::write(&old, b"old").unwrap();
        drop(disk);
        let (disk, _) = Disk::open(&folder).unwrap();
        assert!(!is_there(&old) && !is_there(&new) && is_there(&current));
        check(&disk, 0, 2000);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// Who needs only a few pieces of a region doesn't get all of it, except if these come soon
    /// after each other.
    #[test]
    fn wide_views_read_no_region_for_few_pieces() {
        let folder = folder("disk-few");
        let (mut disk, _) = Disk::open(&folder).unwrap();
        for number in 0..4 * REGION_SIZE / 1000 {
            disk.add(&hash(number), &[7; 1000]).unwrap();
        }
        disk.commit(b"").unwrap();
        let view = disk.view().wide();
        let fetched = view.disk.fetched.as_ref().unwrap();
        let count = || fetched.count.load(Ordering::Relaxed);
        let need = |number| assert!(view.find_near(&hash(number), 0).unwrap().is_some());
        // The first of these are in the first region, and the others in the third one.
        for number in 0..NEEDED - 1 {
            need(number);
            need(2 * REGION_SIZE / 1000 + number);
        }
        assert_eq!(count(), 1);
        need(NEEDED);
        assert_eq!(count(), 2);
        // Now what was needed in the third one is too long ago.
        fetched.needs.fetch_add(NEEDS_KEPT, Ordering::Relaxed);
        need(2 * REGION_SIZE / 1000 + NEEDED);
        assert_eq!(count(), 2);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// A view has the same pieces while the disk changes, each with a number of its own.
    #[test]
    fn views_stay() {
        let folder = folder("disk-views");
        let (mut disk, _) = Disk::open(&folder).unwrap();
        disk.least_merged = 1000;
        add(&mut disk, 0, 1100);
        disk.commit(b"").unwrap();
        let merge = disk.start_merge().unwrap();
        add(&mut disk, 1100, 1500);
        disk.commit(b"").unwrap();
        add(&mut disk, 1500, 1600);
        let view = disk.view();
        let wide = view.view().wide();
        merge.run().unwrap();
        disk.commit(b"").unwrap();
        disk.end_merge(merge, Ok(())).unwrap();
        add(&mut disk, 1600, 5000);
        disk.commit(b"").unwrap();
        disk.settle().unwrap();

        assert_eq!((PREFIX as u64).div_ceil(STEP) * STEP, LEAST_ROOM);
        let mut numbers = std::collections::BTreeSet::new();
        let mut near = 0;
        for number in 0..1500 {
            let place = view.find(&hash(number)).unwrap().unwrap();
            assert_eq!(view.read(&place).unwrap(), piece(number));
            // Another place is no problem, also for a wide one.
            for near in [0, place.near(), near] {
                let found = wide.find_near(&hash(number), near).unwrap();
                assert_eq!(found, Some(place));
                assert_eq!(wide.read(&place).unwrap(), piece(number));
            }
            near = place.near();
            assert!(place.number() < view.numbers());
            assert!(numbers.insert(place.number()));
        }
        for number in 1500..5000 {
            assert_eq!(view.find(&hash(number)).unwrap(), None);
        }
        check(&disk, 0, 5000);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn checks_all_head_versions_without_upgrading_them() {
        let folder = folder("check-versions");
        let (mut disk, _) = Disk::open(&folder).unwrap();
        add(&mut disk, 0, 300);
        disk.commit(&[5; 32]).unwrap();
        disk.settle().unwrap();
        let raw = head_bytes(&disk.summary, b"");
        let bits = disk.summary.buckets.ilog2() as u64;
        let path = format!("{folder}/head");
        drop(disk);
        for (version, size) in [(1u64, 48), (2, 56), (3, 64), (4, 64)] {
            let mut bytes = raw[..size].to_vec();
            let tag = version << 32 | if version < 3 { bits } else { 0 };
            put_u64(&mut bytes, 0, tag);
            for cut in 0..size {
                assert!(read_head(&bytes[..cut]).is_none());
            }
            let mut label = vec![5; 32];
            label.extend_from_slice(b"some progress");
            bytes.extend_from_slice(&label);
            let (summary, found) = read_head(&bytes).unwrap();
            assert_eq!(found, label);
            assert_eq!(summary.buckets, 1 << bits);
            assert_eq!(summary.merged, summary.end);
            let encoded = head_bytes(&summary, &found);
            assert_eq!(u64_at(&encoded, 0), 4u64 << 32);
            assert_eq!(&encoded[64..], &label[..]);
            std::fs::write(&path, &bytes).unwrap();
            let report = inspect(&folder).unwrap();
            assert_eq!(report.version, version);
            assert_eq!(report.anchor, [5; 32]);
            assert_eq!(report.pieces, 300);
            assert_eq!(deep(&folder).unwrap().slots, 300);
            assert_eq!(report.progress_bytes, 13);
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
        }
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn checks_v3_and_v4_table_lengths_and_merge_boundaries() {
        let folder = folder("check-table");
        let (mut disk, _) = Disk::open(&folder).unwrap();
        add(&mut disk, 0, 80);
        disk.commit(&[2; 32]).unwrap();
        let mut merge = disk.merge();
        merge.new.1 = 768;
        let result = merge.run();
        disk.end_merge(merge, result).unwrap();
        add(&mut disk, 80, 94);
        disk.commit(&[3; 32]).unwrap();
        let mut raw = head_bytes(&disk.summary, &[3; 32]);
        let path = format!("{folder}/head");
        assert!(disk.summary.merged < disk.summary.end);
        drop(disk);
        for version in [3u64, 4] {
            put_u64(&mut raw, 0, version << 32);
            for n in [0, 32, 65, 384, (1 << 40) + 256, u64::MAX] {
                put_u64(&mut raw, 56, n);
                assert!(read_head(&raw).is_none());
            }
            for n in [64, 128, 256, 768, 1280, 1 << 40] {
                put_u64(&mut raw, 56, n);
                let (summary, label) = read_head(&raw).unwrap();
                let encoded = head_bytes(&summary, &label);
                assert_eq!(u64_at(&encoded, 56), n);
                assert_eq!(&encoded[8..], &raw[8..]);
                std::fs::write(&path, &raw).unwrap();
                if n == 768 {
                    let report = inspect(&folder).unwrap();
                    assert_eq!(report.pieces, 94);
                    let index = deep(&folder).unwrap();
                    assert_eq!(index.slots, 80);
                    for i in 0..94 {
                        let at = index.find(&hash(i)).unwrap().unwrap();
                        assert_eq!(index.ordinal(at).unwrap(), i as usize);
                    }
                    assert_eq!(report.buckets, n);
                } else {
                    assert!(inspect(&folder).is_err());
                }
            }
            put_u64(&mut raw, 56, 768);
            put_u64(&mut raw, 0, (version << 32) | 6);
            assert!(read_head(&raw).is_none());
        }
        put_u64(&mut raw, 0, 3u64 << 32);
        std::fs::write(&path, &raw).unwrap();
        let (mut disk, label) = Disk::open(&folder).unwrap();
        assert_eq!(label, Some(vec![3; 32]));
        check(&disk, 0, 94);
        add(&mut disk, 94, 95);
        disk.commit(&[4; 32]).unwrap();
        disk = open_again(disk);
        assert_eq!(disk.summary.buckets, 768);
        check(&disk, 0, 95);
        disk.settle().unwrap();
        disk = open_again(disk);
        assert_eq!(disk.summary.buckets, 64);
        check(&disk, 0, 95);
        assert_eq!(inspect(&folder).unwrap().version, 4);
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn position_bounds_and_probe_distance() {
        assert_eq!(layout::hint_start(0, u64::MAX), None);
        assert_eq!(layout::hint_start(1 << 24, 51), None);
        assert_eq!(layout::hint_start(1 << 24, 52), Some(16));
        assert_eq!(layout::hint_start(u64::MAX, u64::MAX), Some((1 << 44) - 16));
        assert!(!layout::fits_piece(u64::MAX, 0, u64::MAX));
        assert!(!layout::fits_piece(16, u64::MAX, u64::MAX));
        for n in [64, 768, 1 << 40] {
            assert!(layout::probe_reaches(n - 1, 1, n, 2));
            assert!(!layout::probe_reaches(n - 1, 1, n, 1));
            assert!(!layout::probe_reaches(n, 1, n, n));
        }
    }

    fn deep(folder: &str) -> Result<ReadIndex, String> {
        Ok(inspect_with_index(folder, true)?.1.unwrap())
    }

    #[test]
    fn deep_checks_copies_and_pending_pieces_by_their_whole_hash() {
        let folder = folder("deep-copies");
        let (mut disk, _) = Disk::open(&folder).unwrap();
        let a = [3; 32];
        let mut b = a;
        b[31] = 9;
        let original = disk.add(&a, b"first").unwrap();
        let copy = disk.add_again(&a, b"first").unwrap();
        disk.commit(&[4; 32]).unwrap();
        disk.settle().unwrap();
        let pending = disk.add(&b, b"other").unwrap();
        disk.commit(&[4; 32]).unwrap();
        let index = deep(&folder).unwrap();
        assert_eq!((index.slots, index.copies), (1, 1));
        for (i, (name, place)) in [(a, original), (a, copy), (b, pending)].iter().enumerate() {
            let at = index.hinted(name, *place).unwrap().unwrap();
            assert_eq!(index.ordinal(at).unwrap(), i);
            assert_eq!(index.piece(at).unwrap().hash, *name);
        }
        assert_eq!(index.find(&a).unwrap(), Some(STEP));
        assert_eq!(index.find(&b).unwrap(), index.hinted(&b, pending).unwrap());
        for wrong in [original - 1, original + 1, copy - 1, original | 0xff_ffff] {
            assert!(matches!(index.hint(&a, wrong).unwrap(), Hint::WrongLength));
            let at = index.locate(&a, wrong).unwrap().unwrap();
            assert_eq!(at, STEP);
            assert_eq!(index.piece(at).unwrap().bytes, b"first");
        }
        for wrong in [0, pending, original + (1 << 24), u64::MAX] {
            assert_eq!(index.hinted(&a, wrong).unwrap(), None);
        }
        disk.add_again(&[99; 32], b"alone").unwrap();
        disk.commit(&[4; 32]).unwrap();
        disk.settle().unwrap();
        assert!(deep(&folder).err().unwrap().contains("no indexed copy"));
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn deep_follows_overflow_across_zero_and_rejects_a_gap() {
        let folder = folder("deep-wrap");
        let (mut disk, _) = Disk::open(&folder).unwrap();
        for i in 0..=SLOTS {
            let mut name = [255; 32];
            name[8..16].copy_from_slice(&(i as u64).to_le_bytes());
            disk.add(&name, b"x").unwrap();
        }
        disk.commit(&[4; 32]).unwrap();
        disk.settle().unwrap();
        let index = deep(&folder).unwrap();
        assert_eq!(index.slots, SLOTS as u64 + 1);
        let mut bytes = vec![0; BUCKET_SIZE];
        disk.table.read(0, &mut bytes).unwrap();
        assert_eq!(used_slots(&bytes), 1);
        let at = slot_at(&bytes, 0).start();
        let name = index.piece(at).unwrap().hash;
        assert_eq!(index.find(&name).unwrap(), Some(at));
        assert!(index.ordinal(at).unwrap() <= SLOTS);
        disk.table.write(1, &bytes).unwrap();
        disk.table.write(0, &vec![0; BUCKET_SIZE]).unwrap();
        assert!(deep(&folder).err().unwrap().contains("lookup stops"));
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn deep_rejects_bad_slots_and_counts_legacy_crash_residue() {
        let folder = folder("deep-slots");
        let (mut disk, _) = Disk::open(&folder).unwrap();
        let name = [0; 32];
        let place = disk.add(&name, &[0; 64]).unwrap();
        disk.commit(&[4; 32]).unwrap();
        disk.settle().unwrap();
        let mut bytes = vec![0; BUCKET_SIZE];
        let write = |bytes: &mut [u8], i, key, place| {
            put_slot(bytes, i, &Slot { key, place });
            disk.table.write(0, bytes).unwrap();
        };
        for (key, target, error) in [
            (1, place, "prefix mismatch"),
            (0, place - 1, "size or hash"),
            (0, place + (1 << 24) - 32, "boundary"),
            (0, 64, "boundary"),
            (0, 0, "live slots"),
        ] {
            write(&mut bytes, 0, key, target);
            assert!(deep(&folder).err().unwrap().contains(error));
        }
        write(&mut bytes, 0, 0, place);
        write(&mut bytes, 1, 0, place);
        assert!(deep(&folder).err().unwrap().contains("duplicate"));
        write(&mut bytes, 1, 0, 0);
        write(&mut bytes, 2, 0, place);
        assert!(deep(&folder).err().unwrap().contains("empty slot"));
        write(&mut bytes, 2, 0, 0);
        write(&mut bytes, 1, 0, u64::MAX);
        assert_eq!(deep(&folder).unwrap().stale, 1);
        write(&mut bytes, 0, 0, u64::MAX);
        assert!(deep(&folder).err().unwrap().contains("live slots"));
        std::fs::remove_dir_all(folder).unwrap();
    }

    /// What version 1 has written: all places are in the table, with some from before a
    /// crash.
    #[test]
    fn older_files() {
        let folder = folder("disk-older");
        let (mut disk, _) = Disk::open(&folder).unwrap();
        add(&mut disk, 0, 1500);
        disk.commit(b"old").unwrap();
        disk.settle().unwrap();
        let mut head = head_bytes(&disk.summary, b"");
        put_u64(&mut head, 0, 1 << 32 | disk.summary.buckets.ilog2() as u64);
        head.truncate(HEAD_SIZE_1);
        head.extend_from_slice(b"old");
        let stale = Slot {
            key: key_of(&hash(1700)),
            place: (disk.end / STEP + 100) << 24 | 700,
        };
        disk.table.add(&[stale]).unwrap();
        drop(disk);
        std::fs::write(format!("{folder}/head"), head).unwrap();
        let (mut disk, label) = Disk::open(&folder).unwrap();
        assert_eq!(label.unwrap(), b"old");
        check(&disk, 0, 1500);
        assert!(!disk.has(&hash(1700)).unwrap());
        assert_eq!(disk.get(&hash(1700)).unwrap(), None);
        add(&mut disk, 1500, 2000);
        disk.commit(b"new").unwrap();
        disk.settle().unwrap();
        check(&disk, 0, 2000);
        disk = open_again(disk);
        check(&disk, 0, 2000);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// The tables of version 2 only grew to twice their size.
    #[test]
    fn older_table() {
        let folder = folder("disk-table");
        let (mut disk, _) = Disk::open(&folder).unwrap();
        add(&mut disk, 0, 1500);
        disk.commit(b"").unwrap();
        let mut merge = disk.merge();
        merge.new.1 = 512;
        let result = merge.run();
        disk.end_merge(merge, result).unwrap();
        add(&mut disk, 1500, 1600);
        disk.commit(b"").unwrap();
        let mut head = head_bytes(&disk.summary, b"");
        put_u64(&mut head, 0, 2 << 32 | 9);
        head.truncate(HEAD_SIZE_2);
        head.extend_from_slice(b"old");
        drop(disk);
        std::fs::write(format!("{folder}/head"), &head).unwrap();
        let (mut disk, label) = Disk::open(&folder).unwrap();
        assert_eq!(label.unwrap(), b"old");
        assert_eq!((disk.summary.buckets, disk.recent.count), (512, 100));
        check(&disk, 0, 1600);
        // From the first `commit` on, `head` is a new one, and the table is as before.
        add(&mut disk, 1600, 2000);
        disk.commit(b"new").unwrap();
        disk = open_again(disk);
        assert_eq!(disk.summary.buckets, 512);
        check(&disk, 0, 2000);
        disk.settle().unwrap();
        assert_eq!(disk.summary.buckets, 64);
        check(&disk, 0, 2000);
        disk = open_again(disk);
        check(&disk, 0, 2000);

        // Sizes that no version has written.
        for (first, buckets) in [
            (2 << 32 | 5, 0),
            (2 << 32 | 41, 0),
            (2 << 32 | 70, 0),
            (3 << 32 | 6, 64),
            (5 << 32, 64),
            (3 << 32, 0),
            (3 << 32, 32),
            (3 << 32, 65),
            (3 << 32, 2 << 40),
            (3 << 32, u64::MAX),
        ] {
            let mut head = head_bytes(&disk.summary, b"");
            assert!(read_head(&head).is_some());
            put_u64(&mut head, 0, first);
            put_u64(&mut head, 56, buckets);
            assert_eq!(read_head(&head), None);
        }
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn sizes_of_tables() {
        let folder = folder("disk-sizes");
        std::fs::create_dir_all(&folder).unwrap();
        let path = format!("{folder}/table");
        let mut last = 0;
        for count in [
            0,
            1,
            13_000,
            14_000,
            52_000,
            53_000,
            104_000,
            105_000,
            3_000_000_000,
        ] {
            let buckets = buckets_for(count);
            let slots = buckets * SLOTS as u64;
            assert!(count <= slots / 5 * 4 && buckets >= last);
            assert!(buckets.is_multiple_of(256) || [64, 128].contains(&buckets));
            // No more than what is needed for so many buckets at once, or twice as many.
            assert!(slots <= count / 4 * 5 + 65_536 || slots <= count * 5 / 2 || buckets == 64);
            last = buckets;
        }

        // The place of each key is where the first bits say, as in older tables.
        let keys = |number: u64| key_of(&hash(number));
        for bits in [6, 7, 9] {
            let table = Table::new(&path, 1 << bits).unwrap();
            for key in (0..1000).map(keys).chain([0, u64::MAX]) {
                assert_eq!(table.bucket_of(key), key >> (64 - bits));
            }
        }
        let table = Table::new(&path, 768).unwrap();
        let mut sorted: Vec<u64> = (0..10_000).map(keys).chain([0, u64::MAX]).collect();
        sorted.sort();
        let places: Vec<u64> = sorted.iter().map(|key| table.bucket_of(*key)).collect();
        assert!(places.is_sorted());
        assert_eq!((places[0], places[10_001]), (0, 767));
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// With a number of buckets that isn't a power of two.
    #[test]
    fn many_pieces() {
        let folder = folder("disk-many");
        let (mut disk, _) = Disk::open(&folder).unwrap();
        let mut done = 0;
        for (count, buckets) in [(104_000, 512), (156_000, 768), (160_000, 1024)] {
            for number in done..count {
                disk.add(&hash(number), &[number as u8]).unwrap();
            }
            done = count;
            disk.commit(b"").unwrap();
            disk.settle().unwrap();
            assert_eq!(disk.summary.buckets, buckets);
            disk = open_again(disk);
            for number in 0..count {
                let found = disk.get(&hash(number)).unwrap();
                assert_eq!(found, Some(vec![number as u8]));
            }
            assert!(!disk.has(&hash(count)).unwrap());
        }
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn entries_from_before_a_crash() {
        let folder = folder("disk-crash");
        let (mut disk, _) = Disk::open(&folder).unwrap();
        disk.add(&hash(1), &piece(1)).unwrap();
        disk.commit(b"one").unwrap();
        let head = std::fs::read(format!("{folder}/head")).unwrap();
        for number in 2..50 {
            disk.add(&hash(number), &piece(number)).unwrap();
        }
        disk.commit(b"many").unwrap();
        drop(disk);

        // As if the computer had stopped just before it replaced `head`.
        std::fs::write(format!("{folder}/head"), head).unwrap();
        let (mut disk, label) = Disk::open(&folder).unwrap();
        assert_eq!(label.unwrap(), b"one");
        check(&disk, 1, 2);
        for number in (2..60).rev() {
            assert!(!disk.has(&hash(number)).unwrap());
            disk.add(&hash(number), &piece(number)).unwrap();
        }
        disk.commit(b"again").unwrap();
        check(&disk, 1, 60);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn full_buckets() {
        let folder = folder("disk-full");
        let (mut disk, _) = Disk::open(&folder).unwrap();
        // All of them want the last bucket, so that some go around to the first.
        let mut all = Vec::new();
        for number in 0..600 {
            let mut hash = hash(number);
            hash[0] = 0xff;
            all.push(hash);
            disk.add(&hash, &piece(number)).unwrap();
        }
        disk.commit(b"").unwrap();
        disk.settle().unwrap();
        for (number, hash) in all.iter().enumerate() {
            assert_eq!(disk.get(hash).unwrap(), Some(piece(number as u64)));
        }
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
