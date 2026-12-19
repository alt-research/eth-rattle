// Pieces of data on disk, each of which is found by its hash. The nodes of the
// tries and the code of contracts are kept in this way.
//
// - `pieces-N` has the pieces, one after another. It only grows.
// - `table-N` says where each of them is. It is a hash table of buckets with 256
//   places each. A piece that finds its bucket full goes into the next one. Nothing
//   in the table ever moves, so that a crash can't lose an entry. When the table is
//   too full, a larger one replaces it.
// - `head` says how much of the files counts, and has a text from the user of this
//   crate that belongs to it. It is replaced last and as a whole. After a crash, what
//   comes after that part of `pieces-N` is written over. The table may still point
//   there, so each piece has its hash, which is checked when it is read.
//
// The places of new pieces stay in memory until the next `commit`. If there are very many,
// they go into a table beside the one that `head` names, which then takes its place.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Error, ErrorKind, Read, Seek, SeekFrom, Write};

pub type Hash = [u8; 32];

const BUCKET_SIZE: usize = 4096;
const SLOT_SIZE: usize = 16;
const SLOTS: usize = BUCKET_SIZE / SLOT_SIZE;
/// The first table has 2 to the power of this many buckets.
const FIRST_BITS: u32 = 6;
/// Pieces start at multiples of this, and the first one isn't at the very beginning,
/// so that no place is zero.
const STEP: u64 = 16;
/// A piece has its size and its hash before it.
const PREFIX: usize = 36;
const MAX_SIZE: usize = (1 << 24) - 1;
/// How much to collect before writing it.
const BUFFER_SIZE: usize = 1 << 20;
/// How many entries of a table to move at once.
const MOVED_AT_ONCE: usize = 1 << 20;
/// How many buckets are read and written at once when entries go into most of them.
const MANY_BUCKETS: u64 = 256;
/// How many new pieces are kept in memory, with their places. A table is written much
/// faster if many go into it at once.
const MOST_FRESH: usize = 1 << 22;
/// How many tables there can be after the one that `head` names. Each is larger.
const MOST_TABLES: u64 = 40;
const VERSION: u64 = 1;
const HEAD_SIZE: usize = 48;

/// What a slot of the table has: the first bytes of the hash, and where the piece is,
/// with its size in the last 24 bits. An empty one has no place.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Slot {
    key: u64,
    place: u64,
}

fn key_of(hash: &Hash) -> u64 {
    let mut key = 0;
    let mut i = 0;
    while i < 8 {
        key = key << 8 | hash[i] as u64;
        i += 1;
    }
    key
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

fn put_u64(bytes: &mut [u8], at: usize, number: u64) {
    let mut i = 0;
    while i < 8 {
        bytes[at + i] = (number >> (8 * i)) as u8;
        i += 1;
    }
}

fn open(path: &str) -> Result<File, Error> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
}

fn size_of(mut file: &File) -> Result<u64, Error> {
    file.seek(SeekFrom::End(0))
}

fn read_at(mut file: &File, at: u64, bytes: &mut [u8]) -> Result<(), Error> {
    file.seek(SeekFrom::Start(at))?;
    file.read_exact(bytes)
}

fn write_at(mut file: &File, at: u64, bytes: &[u8]) -> Result<(), Error> {
    file.seek(SeekFrom::Start(at))?;
    file.write_all(bytes)
}

/// A hash table in a file.
struct Table {
    file: File,
    bits: u32,
}

impl Table {
    /// A new one, in which nothing is.
    fn new(path: &str, bits: u32) -> Result<Table, Error> {
        let file = File::create(path)?;
        file.set_len((BUCKET_SIZE as u64) << bits)?;
        Ok(Table {
            file: open(path)?,
            bits,
        })
    }

    fn buckets(&self) -> u64 {
        1 << self.bits
    }

    fn bucket_of(&self, key: u64) -> u64 {
        key >> (64 - self.bits)
    }

    fn after(&self, bucket: u64) -> u64 {
        (bucket + 1) % self.buckets()
    }

    /// Reads one or more buckets.
    fn read(&self, bucket: u64, bytes: &mut [u8]) -> Result<(), Error> {
        read_at(&self.file, bucket * BUCKET_SIZE as u64, bytes)
    }

    fn write(&self, bucket: u64, bytes: &[u8]) -> Result<(), Error> {
        write_at(&self.file, bucket * BUCKET_SIZE as u64, bytes)
    }

    /// Adds entries, which have to be sorted.
    fn add(&self, entries: &[Slot]) -> Result<(), Error> {
        let count = if entries.len() as u64 > self.buckets() / 4 {
            std::cmp::min(MANY_BUCKETS, self.buckets())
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
                        put_slot(bytes, used, &entries[i]);
                        used += 1;
                    } else {
                        left.push(entries[i]);
                    }
                    i += 1;
                }
            }
            self.write(first, &all)?;
        }
        let mut bytes = vec![0; BUCKET_SIZE];
        // Those whose buckets are full.
        for entry in &left {
            let mut bucket = self.bucket_of(entry.key);
            let mut tried = 0;
            loop {
                self.read(bucket, &mut bytes)?;
                let used = used_slots(&bytes);
                if used < SLOTS {
                    put_slot(&mut bytes, used, entry);
                    self.write(bucket, &bytes)?;
                    break;
                }
                bucket = self.after(bucket);
                tried += 1;
                if tried == self.buckets() {
                    // This can't be, since the table grows before.
                    return Err(Error::from(ErrorKind::InvalidData));
                }
            }
        }
        Ok(())
    }
}

fn used_slots(bytes: &[u8]) -> usize {
    let mut used = 0;
    while used < SLOTS && u64_at(bytes, used * SLOT_SIZE + 8) != 0 {
        used += 1;
    }
    used
}

fn slot_at(bytes: &[u8], i: usize) -> Slot {
    Slot {
        key: u64_at(bytes, i * SLOT_SIZE),
        place: u64_at(bytes, i * SLOT_SIZE + 8),
    }
}

fn put_slot(bytes: &mut [u8], i: usize, slot: &Slot) {
    put_u64(bytes, i * SLOT_SIZE, slot.key);
    put_u64(bytes, i * SLOT_SIZE + 8, slot.place);
}

/// What `head` says.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Summary {
    /// The numbers in the names of the files.
    pieces: u64,
    table: u64,
    bits: u32,
    /// How many pieces there are.
    count: u64,
    /// Where the next one goes.
    end: u64,
    /// How large the pieces were when they were last copied.
    base: u64,
}

/// Its files are too long to show.
impl std::fmt::Debug for Disk {
    fn fmt(&self, out: &mut std::fmt::Formatter) -> std::fmt::Result {
        out.write_str(&self.folder)
    }
}

pub struct Disk {
    folder: String,
    pieces: File,
    table: Table,
    /// What is in the table.
    summary: Summary,
    /// The table that `head` names and what `head` says, if that is older.
    last: Option<(Table, Summary)>,
    /// What isn't in the table yet: where the next piece goes, where each new one is,
    /// and the last ones, which aren't in the file either.
    end: u64,
    fresh: BTreeMap<Hash, u64>,
    buffer: Vec<u8>,
    most_fresh: usize,
}

fn head_bytes(summary: &Summary, label: &[u8]) -> Vec<u8> {
    let mut out = vec![0; HEAD_SIZE];
    put_u64(&mut out, 0, VERSION << 32 | summary.bits as u64);
    put_u64(&mut out, 8, summary.pieces);
    put_u64(&mut out, 16, summary.table);
    put_u64(&mut out, 24, summary.count);
    put_u64(&mut out, 32, summary.end);
    put_u64(&mut out, 40, summary.base);
    out.extend_from_slice(label);
    out
}

fn read_head(bytes: &[u8]) -> Option<(Summary, Vec<u8>)> {
    if bytes.len() < HEAD_SIZE {
        return None;
    }
    let first = u64_at(bytes, 0);
    let bits = (first & 0xff) as u32;
    if first != VERSION << 32 | bits as u64 || bits < FIRST_BITS || bits > 40 {
        return None;
    }
    let summary = Summary {
        bits,
        pieces: u64_at(bytes, 8),
        table: u64_at(bytes, 16),
        count: u64_at(bytes, 24),
        end: u64_at(bytes, 32),
        base: u64_at(bytes, 40),
    };
    Some((summary, bytes[HEAD_SIZE..].to_vec()))
}

impl Disk {
    /// Opens the files in a folder, which it makes if there is none. Also returns the
    /// text that came with the last `commit`, if there was one.
    pub fn open(folder: &str) -> Result<(Disk, Option<Vec<u8>>), String> {
        let fail = |error: Error| format!("{folder}: {error}");
        std::fs::create_dir_all(folder).map_err(fail)?;
        let head = format!("{folder}/head");
        if !std::fs::exists(&head).map_err(fail)? {
            return Ok((Disk::new(folder, 0, 0).map_err(fail)?, None));
        }
        let bytes = std::fs::read(&head).map_err(fail)?;
        let (summary, label) = match read_head(&bytes) {
            Some(found) => found,
            None => return Err(format!("{head}: this file is damaged")),
        };
        let pieces = open(&format!("{folder}/pieces-{}", summary.pieces)).map_err(fail)?;
        let table = open(&format!("{folder}/table-{}", summary.table)).map_err(fail)?;
        let size = size_of(&pieces).map_err(fail)?;
        if size < summary.end
            || size_of(&table).map_err(fail)? != (BUCKET_SIZE as u64) << summary.bits
        {
            return Err(format!("{folder}: a file is too short"));
        }
        // What a crash has left.
        if size > summary.end {
            pieces.set_len(summary.end).map_err(fail)?;
        }
        let mut number = summary.table + 1;
        while number <= summary.table + MOST_TABLES {
            let _ = std::fs::remove_file(format!("{folder}/table-{number}"));
            number += 1;
        }
        let disk = Disk {
            folder: String::from(folder),
            pieces,
            table: Table {
                file: table,
                bits: summary.bits,
            },
            end: summary.end,
            summary,
            last: None,
            fresh: BTreeMap::new(),
            buffer: Vec::new(),
            most_fresh: MOST_FRESH,
        };
        Ok((disk, Some(label)))
    }

    /// New files, which nothing names yet.
    fn new(folder: &str, pieces: u64, table: u64) -> Result<Disk, Error> {
        let path = format!("{folder}/pieces-{pieces}");
        File::create(&path)?;
        let summary = Summary {
            pieces,
            table,
            bits: FIRST_BITS,
            count: 0,
            end: STEP,
            base: STEP,
        };
        Ok(Disk {
            folder: String::from(folder),
            pieces: open(&path)?,
            table: Table::new(&format!("{folder}/table-{table}"), FIRST_BITS)?,
            end: summary.end,
            summary,
            last: None,
            fresh: BTreeMap::new(),
            buffer: Vec::new(),
            most_fresh: MOST_FRESH,
        })
    }

    /// How many pieces there are.
    pub fn len(&self) -> u64 {
        self.summary.count
    }

    pub fn is_empty(&self) -> bool {
        self.summary.count == 0
    }

    /// The files that the next `commit` has to sync. It takes less time if somebody else
    /// has done that shortly before.
    pub fn files(&self) -> [String; 2] {
        [
            format!("{}/pieces-{}", self.folder, self.summary.pieces),
            format!("{}/table-{}", self.folder, self.summary.table),
        ]
    }

    /// Takes all that is here for something that is still needed, so that the files count
    /// as large only once they have grown from here.
    pub fn need_all(&mut self) {
        self.summary.base = self.end;
    }

    /// Whether the files have become much larger than when they were last copied. Then
    /// it is worth it to copy what is still needed to a new place.
    pub fn is_large(&self, spare: u64) -> bool {
        self.summary.end / 2 > self.summary.base + spare
    }

    fn fail(&self, error: Error) -> String {
        format!("{}: {error}", self.folder)
    }

    // Reading.

    /// Finds a piece from before the last `commit`. It may find newer ones too.
    pub fn get(&self, hash: &Hash) -> Result<Option<Vec<u8>>, String> {
        self.find(hash).map_err(|error| self.fail(error))
    }

    fn find(&self, hash: &Hash) -> Result<Option<Vec<u8>>, Error> {
        let key = key_of(hash);
        let mut bucket = self.table.bucket_of(key);
        let mut bytes = vec![0; BUCKET_SIZE];
        let mut tried = 0;
        while tried < self.table.buckets() {
            self.table.read(bucket, &mut bytes)?;
            let mut i = 0;
            while i < SLOTS {
                let slot = slot_at(&bytes, i);
                if slot.place == 0 {
                    return Ok(None);
                }
                if slot.key == key {
                    if let Some(piece) = self.read_piece(&slot, hash)? {
                        return Ok(Some(piece));
                    }
                }
                i += 1;
            }
            bucket = self.table.after(bucket);
            tried += 1;
        }
        Ok(None)
    }

    /// The piece at a place, if it is there and has this hash.
    fn read_piece(&self, slot: &Slot, hash: &Hash) -> Result<Option<Vec<u8>>, Error> {
        let start = (slot.place >> 24) * STEP;
        let size = slot.place as usize & MAX_SIZE;
        if start + (PREFIX + size) as u64 > self.summary.end {
            // This entry is from before a crash, or of a piece that was forgotten.
            return Ok(None);
        }
        let mut bytes = vec![0; PREFIX + size];
        read_at(&self.pieces, start, &mut bytes)?;
        if bytes[4..PREFIX] != hash[..] {
            return Ok(None);
        }
        Ok(Some(bytes[PREFIX..].to_vec()))
    }

    // Writing.

    /// Whether a piece is here, also since the last `commit`.
    pub fn has(&self, hash: &Hash) -> Result<bool, String> {
        if self.fresh.contains_key(hash) {
            return Ok(true);
        }
        Ok(self.get(hash)?.is_some())
    }

    /// Adds a piece that isn't here yet. It only lasts after the next `commit`.
    pub fn add(&mut self, hash: &Hash, piece: &[u8]) -> Result<(), String> {
        if piece.len() > MAX_SIZE {
            return Err(format!("{}: a piece is too large", self.folder));
        }
        self.fresh
            .insert(*hash, (self.end / STEP) << 24 | piece.len() as u64);
        self.buffer
            .extend_from_slice(&(piece.len() as u32).to_le_bytes());
        self.buffer.extend_from_slice(hash);
        self.buffer.extend_from_slice(piece);
        self.end += (PREFIX + piece.len()) as u64;
        while self.end % STEP != 0 {
            self.buffer.push(0);
            self.end += 1;
        }
        if self.fresh.len() >= self.most_fresh {
            return self.spill();
        }
        if self.buffer.len() >= BUFFER_SIZE {
            self.flush().map_err(|error| self.fail(error))?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Error> {
        let start = self.end - self.buffer.len() as u64;
        write_at(&self.pieces, start, &self.buffer)?;
        self.buffer.clear();
        Ok(())
    }

    /// Forgets what has come since the last `commit`.
    pub fn forget(&mut self) {
        if let Some((table, summary)) = self.last.take() {
            self.remove_table(self.summary.table);
            self.table = table;
            self.summary = summary;
        }
        self.end = self.summary.end;
        self.fresh.clear();
        self.buffer.clear();
    }

    /// Makes everything so far last, with a text that says what it is. If this fails,
    /// nothing has come since the last `commit`.
    pub fn commit(&mut self, label: &[u8]) -> Result<(), String> {
        let result = self.try_commit(label);
        self.forget();
        result.map_err(|error| self.fail(error))
    }

    /// If this fails, the file is only in the way.
    fn remove_table(&self, number: u64) {
        let _ = std::fs::remove_file(format!("{}/table-{number}", self.folder));
    }

    /// Puts the places of the new pieces into a table, which makes nothing last yet. If
    /// this fails, nothing has come since the last `commit`.
    pub fn spill(&mut self) -> Result<(), String> {
        let result = self.try_spill();
        if result.is_err() {
            self.forget();
        }
        result.map_err(|error| self.fail(error))
    }

    fn try_spill(&mut self) -> Result<(), Error> {
        self.flush()?;
        let next = self.next_summary();
        // After a crash, the table that `head` names has to be as it was.
        if self.last.is_none() || next.bits != self.table.bits {
            let larger = self.grow(self.summary.table + 1, next.bits)?;
            let old = std::mem::replace(&mut self.table, larger);
            let summary = self.summary.clone();
            self.summary.table += 1;
            self.summary.bits = next.bits;
            if self.last.is_none() {
                self.last = Some((old, summary));
            } else {
                self.remove_table(summary.table);
            }
        }
        self.table.add(&self.entries())?;
        self.summary.end = next.end;
        self.summary.count = next.count;
        self.fresh.clear();
        Ok(())
    }

    /// The places of the new pieces, sorted.
    fn entries(&self) -> Vec<Slot> {
        let mut entries = Vec::with_capacity(self.fresh.len());
        for (hash, place) in &self.fresh {
            entries.push(Slot {
                key: key_of(hash),
                place: *place,
            });
        }
        entries
    }

    /// What the table has with the new pieces. Its number is still the old one.
    fn next_summary(&self) -> Summary {
        let mut next = self.summary.clone();
        next.end = self.end;
        next.count += self.fresh.len() as u64;
        // Up to 6 of 10 slots are used.
        while next.count / 6 >= ((SLOTS as u64) << next.bits) / 10 {
            next.bits += 1;
        }
        next
    }

    fn try_commit(&mut self, label: &[u8]) -> Result<(), Error> {
        self.flush()?;
        self.pieces.sync_all()?;
        let mut next = self.next_summary();
        let mut larger = None;
        if next.bits != self.table.bits {
            next.table += 1;
            larger = Some(self.grow(next.table, next.bits)?);
        }
        let table = larger.as_ref().unwrap_or(&self.table);
        table.add(&self.entries())?;
        table.file.sync_all()?;

        let path = format!("{}/head", self.folder);
        let new = format!("{path}.new");
        let mut file = File::create(&new)?;
        file.write_all(&head_bytes(&next, label))?;
        file.sync_all()?;
        std::fs::rename(&new, &path)?;
        // This is for the new name, before the files that the old one needs go.
        File::open(&self.folder)?.sync_all()?;

        let old = self.summary.table;
        self.summary = next;
        if let Some(table) = larger {
            self.table = table;
            self.remove_table(old);
        }
        if let Some((_, summary)) = self.last.take() {
            self.remove_table(summary.table);
        }
        Ok(())
    }

    /// A larger table with the same entries.
    fn grow(&self, number: u64, bits: u32) -> Result<Table, Error> {
        let larger = Table::new(&format!("{}/table-{number}", self.folder), bits)?;
        let mut bytes = vec![0; BUCKET_SIZE];
        let mut entries = Vec::new();
        let mut bucket = 0;
        while bucket < self.table.buckets() {
            self.table.read(bucket, &mut bytes)?;
            let mut i = 0;
            while i < SLOTS {
                let slot = slot_at(&bytes, i);
                if slot.place != 0 {
                    entries.push(slot);
                }
                i += 1;
            }
            bucket += 1;
            if entries.len() >= MOVED_AT_ONCE || bucket == self.table.buckets() {
                entries.sort();
                larger.add(&entries)?;
                entries.clear();
            }
        }
        Ok(larger)
    }

    /// New files beside these, for a copy of what is still needed. `replace` has to put
    /// them in the place of the old ones.
    pub fn start_copy(&self) -> Result<Disk, String> {
        let (pieces, table) = (self.summary.pieces + 1, self.summary.table + 1);
        Disk::new(&self.folder, pieces, table).map_err(|error| self.fail(error))
    }

    /// Puts a finished copy in the place of these files.
    pub fn replace(&mut self, mut copy: Disk, label: &[u8]) -> Result<(), String> {
        copy.summary.base = copy.end;
        copy.commit(label)?;
        if let Some((_, summary)) = self.last.take() {
            self.remove_table(summary.table);
        }
        let old = std::mem::replace(self, copy).summary;
        let _ = std::fs::remove_file(format!("{}/pieces-{}", self.folder, old.pieces));
        let _ = std::fs::remove_file(format!("{}/table-{}", self.folder, old.table));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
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
        assert!(disk.summary.bits > FIRST_BITS);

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
        disk.replace(copy, b"fewer").unwrap();
        check(&disk, 100, 200);
        assert_eq!(disk.len(), 100);
        drop(disk);
        let (disk, label) = Disk::open(&folder).unwrap();
        assert_eq!(label.unwrap(), b"fewer");
        check(&disk, 100, 200);
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 3);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// More pieces than may wait in memory go to a table of their own.
    #[test]
    fn many_at_once() {
        let folder = folder("disk-many");
        let count = || std::fs::read_dir(&folder).unwrap().count();
        let (mut disk, _) = Disk::open(&folder).unwrap();
        for number in 0..100 {
            disk.add(&hash(number), &piece(number)).unwrap();
        }
        disk.commit(b"few").unwrap();
        let head = std::fs::read(format!("{folder}/head")).unwrap();
        let table = std::fs::read(format!("{folder}/table-0")).unwrap();
        let add = |disk: &mut Disk, from: u64, to: u64| {
            disk.most_fresh = 1000;
            for number in from..to {
                assert!(!disk.has(&hash(number)).unwrap());
                disk.add(&hash(number), &piece(number)).unwrap();
                assert!(disk.fresh.len() < 1000);
                assert!(disk.has(&hash(number)).unwrap() && disk.has(&hash(99)).unwrap());
            }
        };
        let is_as_before = |disk: &Disk| {
            check(disk, 0, 100);
            for number in 100..60_000 {
                assert!(!disk.has(&hash(number)).unwrap());
            }
            assert_eq!(disk.len(), 100);
            assert_eq!(std::fs::read(format!("{folder}/head")).unwrap(), head);
            assert_eq!(std::fs::read(format!("{folder}/table-0")).unwrap(), table);
            assert_eq!(count(), 3);
        };

        // They can be forgotten, also by a crash.
        add(&mut disk, 100, 40_500);
        assert!(disk.summary.table > 1 && disk.summary.bits > FIRST_BITS);
        assert_eq!(count(), 4);
        disk.forget();
        is_as_before(&disk);
        add(&mut disk, 100, 30_500);
        drop(disk);
        let (mut disk, label) = Disk::open(&folder).unwrap();
        assert_eq!(label.unwrap(), b"few");
        is_as_before(&disk);

        add(&mut disk, 100, 50_500);
        disk.commit(b"many").unwrap();
        check(&disk, 0, 50_500);
        assert_eq!((disk.len(), count()), (50_500, 3));
        add(&mut disk, 50_500, 50_510);
        disk.commit(b"more").unwrap();
        drop(disk);
        let (mut disk, label) = Disk::open(&folder).unwrap();
        assert_eq!(label.unwrap(), b"more");
        check(&disk, 0, 50_510);

        // A copy can have many too.
        let mut copy = disk.start_copy().unwrap();
        add_all(&mut copy, 2000, 9500);
        disk.replace(copy, b"fewer").unwrap();
        check(&disk, 2000, 9500);
        assert_eq!((disk.len(), count()), (7500, 3));
        std::fs::remove_dir_all(&folder).unwrap();
    }

    fn add_all(disk: &mut Disk, from: u64, to: u64) {
        disk.most_fresh = 1000;
        for number in from..to {
            disk.add(&hash(number), &piece(number)).unwrap();
        }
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
        for (number, hash) in all.iter().enumerate() {
            assert_eq!(disk.get(hash).unwrap(), Some(piece(number as u64)));
        }
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
