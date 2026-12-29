// What a node keeps in its folder:
//
// - `blocks/all` has each block, its access list, its receipts, and then the senders of
//   its transactions with their hashes, one block after another. The first three are packed
//   with Snappy's format if that makes them smaller. How long all four parts are then comes
//   before them. To find a sender again would take longer than all the rest of an answer to a
//   user, so Reth and Erigon keep them too. Who looks for logs needs the hashes, but nothing
//   else of the transactions. Older versions didn't keep them.
// - `blocks/index` has, for each of them in the same order, the header, where the block
//   is, how the hashes of its transactions start, and a sum of what is there for it.
//   Older versions had a file `blocks` and a file `index`. They would cut both at the first
//   packed block, but give up before that if `blocks` is a folder.
// - `blocks/head` has the hash of the block that was chosen last as the head, and a sum of it.
//   A restart would otherwise take the last one that came. If the file is damaged or its block
//   isn't there, that is what happens.
// - `tries` is a folder with the state after a finalized block, and what is left of
//   the states before it. `crates/disk` says how. A restart has to run only the
//   blocks since.
// - `bad` is a folder with the last blocks that weren't valid, for whoever has to find
//   out why. Each has a file with the block, one with its access list, and one with
//   the reason.

mod check;
#[rustfmt::skip]
#[cfg(not(cargo_build))]
mod mark;
#[cfg(cargo_build)]
mod mark {
    include!(concat!(env!("OUT_DIR"), "/mark.rs"));
}
#[rustfmt::skip]
#[cfg(not(cargo_build))]
mod model;
pub use check::{CheckReport, check_db, inspect_db};

use std::fs::{File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};

use chain::{decode_block, transaction_hash};
use engine::Payload;
use evm::{Fork, Hash};
use hashes::{Keccak, keccak256};
use json::to_hex;
use p2p::{expand, shrink};
use rlp::{Reader, RlpError, put_bytes, put_list, put_u64, size_of_bytes};
use threads::{Begun, Crew, Work};

use crate::places::START_SIZE;
use crate::restart;

/// How many blocks `Store::open` checks at most. All but so many are surely on the disk.
const CHECKED: usize = 1024;
const SUM_SIZE: usize = 8;
/// How many lines of the index somebody gets at once.
const AT_ONCE: usize = 8192;
/// How many bytes of the index come at once.
const READ_SIZE: u64 = 32 << 20;
/// Most lines are shorter than this.
const LINE_SIZE: usize = 1 << 12;
/// No line is longer, even with the whole hashes of 500,000 transactions.
const MOST_LINE: usize = 1 << 24;
/// What comes before the parts of a packed block: how many bytes each of the four takes.
const HEAD_SIZE: usize = 16;
const PARTS: usize = 4;
/// No part of a block is longer than this once it is unpacked.
const MOST_PART: usize = 1 << 30;
/// How many blocks that weren't valid stay on the disk.
const MOST_BAD: usize = 100;

/// Where a block is in the file.
#[derive(Clone, Copy, Debug)]
pub struct Place {
    start: u64,
    block_size: usize,
    access_list_size: usize,
    /// Nothing for a block that this node hasn't run, or that an older version has
    /// written, which didn't keep the receipts.
    receipts_size: Option<usize>,
    /// An older version wrote the bytes as they are. These sizes are always those before
    /// packing.
    is_packed: bool,
    /// Where its line in the index starts.
    line: u64,
}

impl Place {
    pub fn has_receipts(&self) -> bool {
        self.receipts_size.is_some()
    }

    pub fn line(&self) -> u64 {
        self.line
    }

    /// How many bytes there are in all, before packing.
    fn size(&self) -> u64 {
        // A damaged line can say anything.
        let receipts = self.receipts_size.unwrap_or(0) as u64;
        (self.block_size as u64)
            .saturating_add(self.access_list_size as u64)
            .saturating_add(receipts)
    }
}

/// A line of the index.
pub struct Record {
    pub header: Vec<u8>,
    pub place: Place,
    /// How many bytes it takes in the file.
    size: u64,
    /// The first bytes of the hashes of its transactions, one after another. Nothing if the
    /// client that wrote this didn't keep them.
    pub starts: Option<Vec<u8>>,
    /// The start of the hash of what `blocks` has for it. An older version didn't keep
    /// that either.
    sum: Option<Vec<u8>>,
}

/// A block as the file has it.
pub struct Stored {
    pub block: Vec<u8>,
    /// Empty before Amsterdam.
    pub access_list: Vec<u8>,
}

/// The hashes of a block's transactions, one after another.
fn names_of(block: &[u8], fork: Fork) -> Vec<u8> {
    let mut out = Vec::new();
    if let Ok(body) = decode_block(block) {
        for raw in &body.transactions {
            out.extend_from_slice(&transaction_hash(raw, fork));
        }
    }
    out
}

/// The first bytes of such hashes. That is all that `Places` needs.
fn starts_in(names: &[u8]) -> Vec<u8> {
    let names = names.as_chunks::<32>().0;
    let mut starts = Vec::with_capacity(START_SIZE * names.len());
    for name in names {
        starts.extend_from_slice(&name[..START_SIZE]);
    }
    starts
}

pub fn starts_of(block: &[u8], fork: Fork) -> Vec<u8> {
    starts_in(&names_of(block, fork))
}

/// What the file has for the transactions of a block besides the block: an address for each,
/// a hash for each, both, or nothing. Whoever knows how many there are can tell which.
#[derive(Default)]
pub struct Extras {
    bytes: Vec<u8>,
}

impl Extras {
    /// Who has sent the transactions, or nothing if that wasn't kept.
    pub fn senders(&self, count: usize) -> &[[u8; 20]] {
        match self.bytes.len() {
            size if size == 20 * count || size == (20 + 32) * count => {
                self.bytes[..20 * count].as_chunks::<20>().0
            }
            _ => &[],
        }
    }

    /// Their hashes, or nothing if those weren't kept.
    pub fn names(&self, count: usize) -> &[[u8; 32]] {
        match self.bytes.len() {
            size if size == 32 * count || size == (20 + 32) * count => {
                self.bytes[size - 32 * count..].as_chunks::<32>().0
            }
            _ => &[],
        }
    }
}

/// What the store needs of a block that doesn't depend on running it: the hashes of its
/// transactions, the block as the file has it, and the start of its sum.
struct Prepared {
    names: Vec<u8>,
    packed: Option<Vec<u8>>,
    sum: Keccak,
}

fn prepare(block: &[u8], fork: Fork) -> Prepared {
    let packed = pack(block);
    let mut sum = Keccak::new();
    sum.update(packed.as_deref().unwrap_or(block));
    Prepared {
        names: names_of(block, fork),
        packed,
        sum,
    }
}

/// Some bytes in Snappy's format, or nothing if that isn't smaller. So a part that takes as
/// much room as it has bytes is there as it is.
fn pack(bytes: &[u8]) -> Option<Vec<u8>> {
    let packed = shrink(bytes);
    (packed.len() < bytes.len()).then_some(packed)
}

/// Bytes from the file, of which there were so many before packing.
fn unpack(bytes: Vec<u8>, size: usize) -> Option<Vec<u8>> {
    if bytes.len() == size {
        return Some(bytes);
    }
    let bytes = expand(&bytes, size).ok()?;
    (bytes.len() == size).then_some(bytes)
}

/// The sizes in the head of a packed block.
fn sizes_of(head: &[u8; HEAD_SIZE]) -> [usize; PARTS] {
    let size = |at: usize| {
        u32::from_le_bytes([head[at], head[at + 1], head[at + 2], head[at + 3]]) as usize
    };
    [size(0), size(4), size(8), size(12)]
}

/// How far both files are at some time.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Mark {
    end: u64,
    index_end: u64,
    /// How many blocks have come since the start.
    written: u64,
}

/// The blocks that a state on disk needs, for somebody who waits for them without the store.
pub struct Waiting {
    files: Arc<Mutex<Files>>,
    paths: [String; 2],
    mark: Mark,
}

impl Waiting {
    /// Whoever writes blocks may wait for the disk too, and the system says only once that it
    /// couldn't write something. So each has to tell the other.
    pub fn run(&self) -> Result<(), String> {
        let sync = |path: &String| {
            File::open(path)
                .and_then(|file| file.sync_all())
                .map_err(|error| format!("{path}: {error}"))
        };
        let synced = sync(&self.paths[0]).and_then(|()| sync(&self.paths[1]));
        let mut files = lock(&self.files)?;
        let Some((safe, is_unsure)) = mark::settled(
            synced.is_ok(),
            files.is_unsure,
            &files.safe,
            &files.safe_before,
            &self.mark,
        ) else {
            return Err(format!("{}: not all is on the disk", files.folder));
        };
        files.safe = safe;
        files.is_unsure = is_unsure;
        synced
    }
}

/// The open files.
struct Files {
    folder: String,
    blocks: File,
    index: File,
    /// Where the next block goes.
    end: u64,
    /// Where its line goes.
    index_end: u64,
    /// Whether something that isn't a whole line may come after that.
    is_torn: bool,
    /// How many blocks have come since the start.
    written: u64,
    /// Everything up to here is surely on the disk.
    safe: Mark,
    /// The same when `start_sync` was called last.
    safe_before: Mark,
    /// Whether the system couldn't write something after that. It says so only once, and then it
    /// may count as written.
    is_unsure: bool,
    /// How many blocks were written again.
    #[cfg(test)]
    again: usize,
}

/// What a line of the index says about a block, besides what comes from the block itself.
struct Entry {
    header: Vec<u8>,
    place: Place,
    ran: Ran,
}

/// What is left of a block once it has run.
#[derive(Clone, Default)]
pub struct Ran {
    pub access_list: Arc<Vec<u8>>,
    pub receipts: Arc<Vec<Vec<u8>>>,
    /// One address after another. Empty if nobody has looked for them.
    pub senders: Arc<Vec<u8>>,
}

/// How long some receipts are in the files.
fn size_of(receipts: &[Vec<u8>]) -> usize {
    receipts.iter().map(|receipt| size_of_bytes(receipt)).sum()
}

/// What comes with a block that a thread takes care of while the block runs.
enum Rest {
    /// The block still runs.
    Missing,
    /// It isn't valid.
    Unwanted,
    Here(Arc<Entry>),
}

/// A block for the store. A thread hashes it while it runs, and writes it after that, so that
/// nobody has to wait for either.
struct Keeping {
    files: Arc<Mutex<Files>>,
    block: Arc<Vec<u8>>,
    fork: Fork,
    rest: Mutex<Rest>,
    has_rest: Condvar,
}

impl Keeping {
    fn set(&self, new: Rest) {
        if let Ok(mut rest) = self.rest.lock() {
            if let Rest::Missing = *rest {
                *rest = new;
                self.has_rest.notify_all();
            }
        }
    }

    fn runs(&self) -> bool {
        match self.rest.lock() {
            Ok(rest) => matches!(*rest, Rest::Missing),
            Err(_) => false,
        }
    }

    /// Waits until the block has run.
    fn entry(&self) -> Option<Arc<Entry>> {
        let mut rest = self.rest.lock().ok()?;
        loop {
            match &*rest {
                Rest::Missing => rest = self.has_rest.wait(rest).ok()?,
                Rest::Unwanted => return None,
                Rest::Here(entry) => return Some(Arc::clone(entry)),
            }
        }
    }
}

impl Work for Keeping {
    type Own = ();
    /// The hashes of its transactions, or why it couldn't be written. Nothing if it wasn't
    /// valid.
    type Done = Option<Result<Vec<u8>, String>>;

    fn start(&self) {}

    fn piece(&self, _: &mut (), _: usize) -> Option<Result<Vec<u8>, String>> {
        let prepared = prepare(&self.block, self.fork);
        let entry = self.entry()?;
        Some(lock(&self.files).and_then(|mut files| files.add(&entry, &self.block, prepared)))
    }
}

/// The block that is under way.
struct UnderWay {
    keeping: Arc<Keeping>,
    number: u64,
    /// Nothing once it couldn't be written. It stays here, and somebody tries again.
    begun: Option<Begun<Keeping>>,
}

pub struct Store {
    folder: String,
    files: Arc<Mutex<Files>>,
    /// Where the next block goes, once the one that is under way is written.
    end: u64,
    /// The same for its line in the index.
    line: u64,
    head: File,
    shelf: Shelf,
    writer: Crew,
    under_way: Option<UnderWay>,
    /// The numbers of blocks that were written since `take_written`, and the hashes of their
    /// transactions.
    written: Vec<(u64, Vec<u8>)>,
}

fn lock(files: &Mutex<Files>) -> Result<MutexGuard<'_, Files>, String> {
    files
        .lock()
        .map_err(|_| String::from("a thread has died while it had the files"))
}

/// Whoever drops the store may open its files again.
impl Drop for Store {
    fn drop(&mut self) {
        self.give_up();
        let _ = self.settle();
    }
}

/// Reads the next part of a file, from this place on, and adds it to what is here already.
/// Returns how many bytes have come.
fn more(file: &File, from: u64, bytes: &mut Vec<u8>) -> std::io::Result<usize> {
    let left = file.metadata()?.len().saturating_sub(from);
    let part = threads::read_part(file, from, std::cmp::min(left, READ_SIZE) as usize)?;
    bytes.extend_from_slice(&part);
    Ok(part.len())
}

/// Reads single lines of the index while others use the store.
pub struct Lines {
    path: String,
    index: File,
}

impl Lines {
    /// Before the store itself opens the folder, or after that.
    pub fn open(folder: &str) -> Result<Lines, String> {
        make_folder(folder)?;
        let path = index_in(folder);
        let index = open(&path)?;
        Ok(Lines { path, index })
    }

    /// The line that starts here.
    pub fn read(&self, line: u64) -> Result<Record, String> {
        let mut bytes = Vec::new();
        let mut size = LINE_SIZE;
        loop {
            let before = bytes.len();
            bytes.resize(size, 0);
            let count = self
                .index
                .read_at(&mut bytes[before..], line + before as u64)
                .map_err(|error| format!("{}: {error}", self.path))?;
            bytes.truncate(before + count);
            if let Ok(record) = record(&mut Reader::new(&bytes), line) {
                return Ok(record);
            }
            if count == 0 || bytes.len() >= MOST_LINE {
                return Err(format!("{}: the line at {line} is damaged", self.path));
            }
            size = 4 * bytes.len();
        }
    }
}

fn blocks_in(folder: &str) -> String {
    format!("{folder}/blocks/all")
}

fn index_in(folder: &str) -> String {
    format!("{folder}/blocks/index")
}

fn head_in(folder: &str) -> String {
    format!("{folder}/blocks/head")
}

/// Makes the folder for the blocks, with the files of an older version if there are any. It
/// gets its name at the end, so if this is interrupted, the next start goes on with it.
fn make_folder(folder: &str) -> Result<(), String> {
    move_older(folder).map_err(|error| format!("{folder}: {error}"))
}

fn move_older(folder: &str) -> std::io::Result<()> {
    let (old, new) = (format!("{folder}/blocks"), format!("{folder}/blocks.new"));
    if std::fs::metadata(&old).is_ok_and(|about| about.is_dir()) {
        return Ok(());
    }
    std::fs::create_dir_all(&new)?;
    let index = (format!("{folder}/index"), format!("{new}/index"));
    for (from, to) in [index, (old.clone(), format!("{new}/all"))] {
        match std::fs::rename(from, to) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
    }
    File::open(&new)?.sync_all()?;
    std::fs::rename(&new, &old)?;
    File::open(folder)?.sync_all()
}

fn open(path: &str) -> Result<File, String> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(|error| format!("{path}: {error}"))
}

fn record(reader: &mut Reader, line: u64) -> Result<Record, RlpError> {
    parse_record(reader, line, false)
}

// Older clients kept complete hashes. Inspect their width before starts_in
// discards all but the prefixes, without changing recovery of older indexes.
fn parse_record(reader: &mut Reader, line: u64, inspecting: bool) -> Result<Record, RlpError> {
    let mut fields = reader.list()?;
    let header = fields.raw()?.to_vec();
    let mut place = Place {
        start: fields.u64()?,
        block_size: fields.u64()? as usize,
        access_list_size: fields.u64()? as usize,
        receipts_size: None,
        is_packed: false,
        line,
    };
    // The size of the receipts, if there are any, the hashes, the sum, and how many bytes
    // the packed block takes with its head.
    let mut rest = Vec::new();
    while !fields.is_empty() {
        if rest.len() == 4 {
            return Err(RlpError::TrailingBytes);
        }
        rest.push(fields.raw()?);
    }
    let mut size = None;
    if let Some(last) = rest.last() {
        // Neither hashes nor a sum have such a size.
        let mut last = Reader::new(last);
        if (1..SUM_SIZE).contains(&last.bytes()?.len()) {
            size = Some(Reader::new(rest[rest.len() - 1]).u64()?);
            place.is_packed = true;
            rest.pop();
        }
    }
    let mut sum = None;
    if let Some(last) = rest.last() {
        // Hashes have other sizes.
        let last = Reader::new(last).bytes()?;
        if last.len() == SUM_SIZE {
            sum = Some(last.to_vec());
            rest.pop();
        }
    }
    let mut starts = None;
    if let Some(last) = rest.pop() {
        let bytes = Reader::new(last).bytes()?;
        starts = Some(match place.is_packed {
            true => bytes.to_vec(),
            // An older version wrote the whole hashes.
            false if inspecting && !bytes.len().is_multiple_of(32) => {
                return Err(RlpError::WrongLength);
            }
            false => starts_in(bytes),
        });
    }
    if let Some(size) = rest.pop() {
        place.receipts_size = Some(Reader::new(size).u64()? as usize);
    }
    if !rest.is_empty() {
        return Err(RlpError::TrailingBytes);
    }
    Ok(Record {
        header,
        size: size.unwrap_or(place.size()),
        place,
        starts,
        sum,
    })
}

/// Whether the block with this hash has one of the lines up to a place.
fn has_line(index: &File, end: u64, hash: &Hash) -> std::io::Result<bool> {
    let (mut bytes, mut used, mut at) = (Vec::new(), 0, 0);
    while at < end {
        let mut reader = Reader::new(&bytes[used..]);
        if let Ok(record) = record(&mut reader, at) {
            if keccak256(&record.header) == *hash {
                return Ok(true);
            }
            let line = bytes.len() - used - reader.rest().len();
            at += line as u64;
            used += line;
            continue;
        }
        bytes.drain(..used);
        used = 0;
        if more(index, at + bytes.len() as u64, &mut bytes)? == 0 {
            break;
        }
    }
    Ok(false)
}

/// How many bytes the files in a folder have, without those in folders below.
fn size_of_files(folder: &str) -> u64 {
    let mut size = 0;
    if let Ok(entries) = std::fs::read_dir(folder) {
        for entry in entries.flatten() {
            if let Ok(about) = entry.metadata() {
                if about.is_file() {
                    size += about.len();
                }
            }
        }
    }
    size
}

/// The names of the blocks in the folder `bad`, the newest at the end. Each begins with a
/// number that counts them.
fn bad_names(folder: &str) -> Vec<String> {
    let mut names = Vec::new();
    if let Ok(entries) = std::fs::read_dir(folder) {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                if let Some(name) = name.strip_suffix(".txt") {
                    names.push(String::from(name));
                }
            }
        }
    }
    names.sort();
    names
}

impl Store {
    pub fn size(&self) -> u64 {
        let within = |name: &str| size_of_files(&format!("{}/{name}", self.folder));
        size_of_files(&self.folder) + within("blocks") + within("tries")
    }

    /// Opens the files in a folder, which it makes if there is none, and gives away what the
    /// index has, many lines at once. After a `sync` came the state on disk, which is the one
    /// after the block with this hash. If nothing is left, the caller adds the first block again.
    pub fn open<F>(
        folder: &str,
        synced: Option<&Hash>,
        first: &Hash,
        mut each: F,
    ) -> Result<Store, String>
    where
        F: FnMut(Vec<Record>) -> Result<(), String>,
    {
        make_folder(folder)?;
        let (mut blocks, index) = (open(&blocks_in(folder))?, open(&index_in(folder))?);
        let fail = |error: std::io::Error| format!("{folder}: {error}");
        // They may be new.
        let sync = |path: &str| File::open(path)?.sync_all();
        sync(&format!("{folder}/blocks")).map_err(fail)?;
        let size = blocks.seek(SeekFrom::End(0)).map_err(fail)?;

        // The last lines may be incomplete, or their blocks, if the node was
        // stopped while it wrote them.
        let mut last = Vec::new();
        let (mut bytes, mut used) = (Vec::new(), 0);
        let (mut good, mut end) = (0u64, 0u64);
        loop {
            let mut reader = Reader::new(&bytes[used..]);
            let next = record(&mut reader, good);
            let left = reader.rest().len();
            let next = match next {
                Ok(next) => next,
                Err(_) => {
                    // The rest of the line may still be in the file.
                    bytes.drain(..used);
                    used = 0;
                    let from = good + bytes.len() as u64;
                    if more(&index, from, &mut bytes).map_err(fail)? == 0 {
                        break;
                    }
                    continue;
                }
            };
            if next.place.start != end || next.size > size - end {
                break;
            }
            end += next.size;
            let line = bytes.len() - left - used;
            good += line as u64;
            used += line;
            last.push(next);
            if last.len() >= AT_ONCE + CHECKED {
                each(last.drain(..AT_ONCE).collect())?;
            }
        }
        let count = last.len().saturating_sub(CHECKED);
        each(last.drain(..count).collect())?;
        let is_synced = |record: &Record| Some(&keccak256(&record.header)) == synced;
        let synced_at = last.iter().rposition(is_synced);
        // The block of the state on disk was safe before the state was, so without it the files
        // are damaged. All blocks after that place may still be good, and the state is of no use
        // without them. So nothing may be cut off then. The block is among the last lines, or
        // before the damaged place, or all there is to a start is the first block: the state is
        // after it, or there is none, and the caller makes sure of the first one again.
        let is_first = synced.is_none_or(|hash| *hash == *first);
        let keeps_state = |index: &File, cut: usize, end: u64| -> Result<bool, String> {
            let before = match synced {
                Some(hash) if synced_at.is_none() && !is_first => {
                    has_line(index, end, hash).map_err(fail)?
                }
                _ => false,
            };
            Ok(restart::may_cut(synced_at, cut, is_first, before))
        };
        let damaged = |end: u64| {
            let path = index_in(folder);
            format!("{path}: damaged from byte {end} on, before the block of the state on disk")
        };
        if (index.metadata().map_err(fail)?.len() > good || size > end)
            && !keeps_state(&index, last.len(), good)?
        {
            return Err(damaged(good));
        }
        let mut files = Files {
            folder: String::from(folder),
            blocks,
            index,
            end,
            index_end: good,
            is_torn: false,
            written: 0,
            safe: Mark::default(),
            safe_before: Mark::default(),
            is_unsure: false,
            #[cfg(test)]
            again: 0,
        };
        files.cut().map_err(fail)?;
        // If the power fails, the computer may have written a line and not yet its block.
        // Those before the last `sync` are safe.
        let safe = restart::safe_at(synced_at, last.len());
        if let Some(next) = last.get(safe) {
            files.safe.end = next.place.start;
            files.safe.index_end = next.place.line;
        } else {
            files.safe = files.mark();
        }
        let check = |_: &mut (), index: usize| files.is_whole(&last[safe + index]);
        let count = threads::processors();
        let checks = threads::share_out(last.len() - safe, count, || (), check);
        let mut whole = Vec::with_capacity(last.len() - safe);
        for is_whole in checks {
            whole.push(is_whole.map_err(fail)?);
        }
        // The first line whose block isn't whole ends the files, if the block of the state on
        // disk stays.
        let good = safe + restart::whole_prefix(&whole);
        if let Some(next) = last.get(good) {
            if !keeps_state(&files.index, good, next.place.line)? {
                return Err(damaged(next.place.line));
            }
            files.end = next.place.start;
            files.index_end = next.place.line;
            files.cut().map_err(fail)?;
        }
        last.truncate(good);
        files.written = (good - safe) as u64;
        // Whoever wrote these may have ended after the system couldn't bring them to the disk. If
        // this fails, the next save tries again.
        files.is_unsure = good > safe;
        let _ = files.write_again();
        each(last)?;
        Ok(Store {
            head: open(&head_in(folder))?,
            folder: String::from(folder),
            end: files.end,
            line: files.index_end,
            files: Arc::new(Mutex::new(files)),
            shelf: Shelf::open(folder)?,
            writer: Crew::new(),
            under_way: None,
            written: Vec::new(),
        })
    }

    /// Keeps a block that isn't valid.
    pub fn add_bad(&self, payload: &Payload, reason: &str) -> Result<(), String> {
        let folder = format!("{}/bad", self.folder);
        let hash = to_hex(&payload.hash);
        let names = bad_names(&folder);
        if names.iter().any(|name| name.ends_with(&hash)) {
            return Ok(());
        }
        let last = names.last().and_then(|name| name.split('-').next());
        let last = last.and_then(|count| count.parse::<u32>().ok());
        let count = last.unwrap_or(0).saturating_add(1);
        let name = format!("{folder}/{count:010}-{}-{hash}", payload.number);
        let text = format!(
            "block {} {}\nafter {}\n{reason}\n{}\n",
            payload.number,
            hash,
            to_hex(&payload.parent_hash),
            crate::client_name()
        );
        let write = || {
            std::fs::create_dir_all(&folder)?;
            std::fs::write(format!("{name}.rlp"), payload.block.as_slice())?;
            std::fs::write(format!("{name}.list.rlp"), &payload.access_list)?;
            std::fs::write(format!("{name}.txt"), text)?;
            let names = bad_names(&folder);
            for old in &names[..names.len().saturating_sub(MOST_BAD)] {
                for end in ["rlp", "list.rlp", "txt"] {
                    let _ = std::fs::remove_file(format!("{folder}/{old}.{end}"));
                }
            }
            Ok(())
        };
        write().map_err(|error: std::io::Error| {
            // Nobody would find them again without the last file.
            for end in ["rlp", "list.rlp", "txt"] {
                let _ = std::fs::remove_file(format!("{name}.{end}"));
            }
            format!("{folder}: {error}")
        })
    }

    /// The last blocks that weren't valid, the newest at the end.
    pub fn bad(&self, most: usize) -> Vec<Vec<u8>> {
        let folder = format!("{}/bad", self.folder);
        let names = bad_names(&folder);
        let mut out = Vec::new();
        for name in &names[names.len().saturating_sub(most)..] {
            if let Ok(block) = std::fs::read(format!("{folder}/{name}.rlp")) {
                out.push(block);
            }
        }
        out
    }

    /// Empties both files.
    pub fn clear(&mut self) -> Result<(), String> {
        self.settle()?;
        self.written.clear();
        let mut files = lock(&self.files)?;
        // Before the bytes change, so that nobody takes others for a block.
        self.shelf.known += 1;
        self.shelf.count.store(self.shelf.known, Ordering::SeqCst);
        (files.end, files.index_end) = (0, 0);
        files.safe = files.mark();
        files.safe_before = files.safe;
        (self.end, self.line) = (0, 0);
        let result = files.cut();
        result.map_err(|error| format!("{}: {error}", self.folder))
    }

    /// What `sync` does, for somebody who has no store.
    pub fn start_sync(&mut self) -> Result<Waiting, String> {
        self.settle()?;
        let mut files = lock(&self.files)?;
        files.write_again()?;
        files.safe_before = files.safe;
        Ok(Waiting {
            files: Arc::clone(&self.files),
            paths: [blocks_in(&self.folder), index_in(&self.folder)],
            mark: files.mark(),
        })
    }

    /// The block that was chosen last as the head.
    pub fn head(&self) -> Option<Hash> {
        let mut bytes = [0; 32 + SUM_SIZE];
        self.head.read_exact_at(&mut bytes, 0).ok()?;
        let hash = *bytes.first_chunk::<32>()?;
        (keccak256(&hash)[..SUM_SIZE] == bytes[32..]).then_some(hash)
    }

    /// Notes a new one. This doesn't wait for the disk. Blocks can be lost too if the power fails,
    /// and the consensus client chooses again after a start.
    pub fn note_head(&self, hash: &Hash) -> Result<(), String> {
        let mut bytes = hash.to_vec();
        bytes.extend_from_slice(&keccak256(hash)[..SUM_SIZE]);
        let write = self.head.write_all_at(&bytes, 0);
        write.map_err(|error| format!("{}: {error}", head_in(&self.folder)))
    }

    /// Makes sure that all of it stays, even if the computer stops.
    pub fn sync(&mut self) -> Result<(), String> {
        self.settle()?;
        lock(&self.files)?.sync()
    }

    /// Adds a block, with what is left of it if it has been run.
    pub fn add(
        &mut self,
        header: &[u8],
        fork: Fork,
        block: &[u8],
        ran: Option<&Ran>,
    ) -> Result<(Place, Vec<u8>), String> {
        self.settle()?;
        let entry = self.entry(header.to_vec(), block, ran);
        let starts = lock(&self.files)?.add(&entry, block, prepare(block, fork))?;
        self.note_end()?;
        Ok((entry.place, starts))
    }

    fn note_end(&mut self) -> Result<(), String> {
        let files = lock(&self.files)?;
        (self.end, self.line) = (files.end, files.index_end);
        Ok(())
    }

    fn entry(&self, header: Vec<u8>, block: &[u8], ran: Option<&Ran>) -> Entry {
        Entry {
            header,
            place: Place {
                start: self.end,
                block_size: block.len(),
                access_list_size: ran.map_or(0, |ran| ran.access_list.len()),
                receipts_size: ran.map(|ran| size_of(&ran.receipts)),
                is_packed: true,
                line: self.line,
            },
            ran: ran.cloned().unwrap_or_default(),
        }
    }

    // Blocks that go to the files while others go on.

    /// Lets a thread prepare a block that is about to run. The one before it is written then.
    /// If that can't be, nothing else can be added.
    pub fn begin_block(
        &mut self,
        number: u64,
        block: &Arc<Vec<u8>>,
        fork: Fork,
    ) -> Result<(), String> {
        self.give_up();
        self.settle()?;
        let keeping = Arc::new(Keeping {
            files: Arc::clone(&self.files),
            block: Arc::clone(block),
            fork,
            rest: Mutex::new(Rest::Missing),
            has_rest: Condvar::new(),
        });
        let begun = self.writer.begin(Arc::clone(&keeping), 1, 1);
        self.under_way = Some(UnderWay {
            keeping,
            number,
            begun: Some(begun),
        });
        Ok(())
    }

    /// The block that has begun is valid, so it goes to the files. Returns where it will be,
    /// or nothing if none has begun. Whatever needs the files waits until it is there.
    pub fn end_block(&mut self, header: Vec<u8>, ran: &Ran) -> Option<Place> {
        let keeping = Arc::clone(&self.under_way.as_ref()?.keeping);
        let entry = self.entry(header, &keeping.block, Some(ran));
        let place = entry.place;
        keeping.set(Rest::Here(Arc::new(entry)));
        Some(place)
    }

    /// The block that has begun isn't wanted if it still runs.
    pub fn give_up(&mut self) {
        if let Some(under_way) = &self.under_way {
            under_way.keeping.set(Rest::Unwanted);
        }
    }

    /// Waits until the block that has ended last is in the files. If it can't be written, it
    /// stays here, and the next call tries again. One that still runs may go on.
    fn settle(&mut self) -> Result<(), String> {
        if self.under_way.as_ref().is_some_and(|it| it.keeping.runs()) {
            return Ok(());
        }
        let Some(mut under_way) = self.under_way.take() else {
            return Ok(());
        };
        let result = match under_way.begun.take() {
            Some(begun) => begun.finish().pop().flatten(),
            None => under_way.keeping.piece(&mut (), 0),
        };
        match result {
            Some(Ok(starts)) => {
                self.written.push((under_way.number, starts));
                self.note_end()?;
            }
            Some(Err(problem)) => {
                self.under_way = Some(under_way);
                return Err(problem);
            }
            None => (),
        }
        Ok(())
    }

    /// The numbers of the blocks that `end_block` was called for since the last time, and the hashes
    /// of their transactions, once they are written.
    pub fn take_written(&mut self) -> Vec<(u64, Vec<u8>)> {
        // Whoever adds the next one hears of a problem.
        let _ = self.settle();
        std::mem::take(&mut self.written)
    }

    // Reading.

    /// Reads the block here, and those before it, while others have the store.
    pub fn shelf(&mut self, place: &Place) -> Result<Shelf, String> {
        // It may be under way.
        if place.start >= self.end {
            self.settle()?;
        }
        Ok(self.shelf.clone())
    }

    pub fn read(&mut self, place: &Place) -> Result<Stored, String> {
        self.shelf(place)?.read(place)
    }

    pub fn access_list(&mut self, place: &Place) -> Result<Vec<u8>, String> {
        self.shelf(place)?.access_list(place)
    }

    pub fn receipts(&mut self, place: &Place) -> Result<Option<Vec<Vec<u8>>>, String> {
        self.shelf(place)?.receipts(place)
    }
}

/// Reads blocks from their file, for as many as want to at the same time.
#[derive(Clone)]
pub struct Shelf {
    folder: Arc<String>,
    blocks: Arc<File>,
    /// How often the files have been emptied, and how often when this was made. Later the
    /// places from then mean nothing.
    count: Arc<AtomicU64>,
    known: u64,
}

impl Shelf {
    fn open(folder: &str) -> Result<Shelf, String> {
        Ok(Shelf {
            folder: Arc::new(String::from(folder)),
            blocks: Arc::new(open(&blocks_in(folder))?),
            count: Arc::new(AtomicU64::new(0)),
            known: 0,
        })
    }

    /// A block without its access list, and what was kept for its transactions.
    pub fn block_and_extras(&self, place: &Place) -> Result<(Vec<u8>, Extras), String> {
        let [block, _, _, bytes] = self.parts(place, [true, false, false, true])?;
        Ok((block, Extras { bytes }))
    }

    /// Only what was kept for the transactions of a block.
    pub fn extras(&self, place: &Place) -> Result<Extras, String> {
        let [_, _, _, bytes] = self.parts(place, [false, false, false, true])?;
        Ok(Extras { bytes })
    }

    pub fn read(&self, place: &Place) -> Result<Stored, String> {
        let [block, access_list, _, _] = self.parts(place, [true, true, false, false])?;
        Ok(Stored { block, access_list })
    }

    /// Only the access list of a block. If it has none, this reads nothing.
    pub fn access_list(&self, place: &Place) -> Result<Vec<u8>, String> {
        if place.access_list_size == 0 {
            return Ok(Vec::new());
        }
        let [_, access_list, _, _] = self.parts(place, [false, true, false, false])?;
        Ok(access_list)
    }

    fn damaged(&self) -> String {
        format!("{}: a block is damaged", self.folder)
    }

    /// The parts of a block that somebody wants, as they were before packing.
    fn parts(&self, place: &Place, wanted: [bool; PARTS]) -> Result<[Vec<u8>; PARTS], String> {
        let fill = |start: u64, bytes: &mut [u8]| {
            self.blocks
                .read_exact_at(bytes, start)
                .map_err(|error| format!("{}: {error}", self.folder))
        };
        let mut sizes = [
            place.block_size,
            place.access_list_size,
            place.receipts_size.unwrap_or(0),
            0,
        ];
        let (mut start, mut stored) = (place.start, sizes);
        if place.is_packed {
            let mut head = [0; HEAD_SIZE];
            fill(start, &mut head)?;
            stored = sizes_of(&head);
            start += HEAD_SIZE as u64;
            // Only the head knows how long this is. There can't be more transactions than the
            // block has bytes, but one can be shorter than an address.
            sizes[3] = std::cmp::min(stored[3], (20 + 32) * sizes[0]);
        }
        let mut found = [Vec::new(), Vec::new(), Vec::new(), Vec::new()];
        for i in 0..PARTS {
            if stored[i] > sizes[i] {
                return Err(self.damaged());
            }
            if wanted[i] {
                found[i] = vec![0; stored[i]];
                fill(start, &mut found[i])?;
            }
            start += stored[i] as u64;
        }
        if self.count.load(Ordering::SeqCst) != self.known {
            return Err(format!("{}: the blocks have left it", self.folder));
        }
        let mut out = [Vec::new(), Vec::new(), Vec::new(), Vec::new()];
        for (i, bytes) in found.into_iter().enumerate() {
            if wanted[i] {
                out[i] = unpack(bytes, sizes[i]).ok_or_else(|| self.damaged())?;
            }
        }
        Ok(out)
    }

    /// The encoded receipts of a block, if they were kept.
    pub fn receipts(&self, place: &Place) -> Result<Option<Vec<Vec<u8>>>, String> {
        if !place.has_receipts() {
            return Ok(None);
        }
        let [_, _, bytes, _] = self.parts(place, [false, false, true, false])?;
        let damaged = |error: RlpError| format!("{}: receipts are damaged: {error:?}", self.folder);
        let mut reader = Reader::new(&bytes);
        let mut out = Vec::new();
        while !reader.is_empty() {
            out.push(reader.bytes().map_err(damaged)?.to_vec());
        }
        Ok(Some(out))
    }
}

/// Whether the line of a block has the same header as the block, of which these are the bytes in
/// the file. The sum says nothing of the line itself.
fn has_header(record: &Record, stored: &[u8]) -> bool {
    let size = record.place.block_size;
    // The first block of a chain has nothing else.
    if size == 0 {
        return true;
    }
    let Some(block) = unpack(stored.to_vec(), size) else {
        return false;
    };
    let header = Reader::of_list(&block).and_then(|mut parts| parts.raw());
    header.is_ok_and(|header| header == record.header)
}

impl Files {
    fn is_whole(&self, record: &Record) -> std::io::Result<bool> {
        let sum = match &record.sum {
            Some(sum) => sum,
            None => return Ok(true),
        };
        let mut bytes = vec![0; record.size as usize];
        self.blocks.read_exact_at(&mut bytes, record.place.start)?;
        let mut size = record.place.block_size;
        if record.place.is_packed {
            let Some(head) = bytes.first_chunk() else {
                return Ok(false);
            };
            size = sizes_of(head)[0];
            // The head is only known after the block has run, so it comes last in the sum.
            bytes.rotate_left(HEAD_SIZE);
        }
        let is_right = keccak256(&bytes)[..SUM_SIZE] == sum[..];
        Ok(is_right
            && bytes
                .get(..size)
                .is_some_and(|block| has_header(record, block)))
    }

    fn mark(&self) -> Mark {
        Mark {
            end: self.end,
            index_end: self.index_end,
            written: self.written,
        }
    }

    fn sync(&mut self) -> Result<(), String> {
        self.write_again()?;
        let synced = self.blocks.sync_all().and_then(|()| self.index.sync_all());
        let mark = self.mark();
        // Nothing is unsure after `write_again`, so this always settles.
        if let Some((safe, is_unsure)) = mark::settled(
            synced.is_ok(),
            self.is_unsure,
            &self.safe,
            &self.safe,
            &mark,
        ) {
            self.safe = safe;
            self.is_unsure = is_unsure;
        }
        synced.map_err(|error| format!("{}: {error}", self.folder))
    }

    /// If the system may have given up on something, writes all again that isn't surely on the
    /// disk.
    fn write_again(&mut self) -> Result<(), String> {
        if !self.is_unsure {
            return Ok(());
        }
        let written = self.try_write_again();
        written.map_err(|error| format!("{}: {error}", self.folder))?;
        self.is_unsure = false;
        Ok(())
    }

    fn try_write_again(&mut self) -> std::io::Result<()> {
        let lost = || {
            std::io::Error::other(
                "some of the last blocks are lost, so no state goes to the disk before a restart",
            )
        };
        let size = (self.index_end - self.safe.index_end) as usize;
        let lines = threads::read_part(&self.index, self.safe.index_end, size)?;
        let mut reader = Reader::new(&lines);
        while !reader.is_empty() {
            let line = self.index_end - reader.rest().len() as u64;
            let record = record(&mut reader, line).map_err(|_| lost())?;
            // It may have come from the disk again.
            if !self.is_whole(&record)? {
                return Err(lost());
            }
            let block = threads::read_part(&self.blocks, record.place.start, record.size as usize)?;
            self.blocks.write_all_at(&block, record.place.start)?;
            #[cfg(test)]
            {
                self.again += 1;
            }
        }
        self.index.write_all_at(&lines, self.safe.index_end)
    }

    /// Cuts off what comes after the good part of both files.
    fn cut(&mut self) -> std::io::Result<()> {
        self.index.set_len(self.index_end)?;
        self.index.seek(SeekFrom::Start(self.index_end))?;
        self.blocks.set_len(self.end)?;
        self.is_torn = false;
        Ok(())
    }

    /// Writes a block, and returns the hashes of its transactions.
    fn add(&mut self, entry: &Entry, block: &[u8], prepared: Prepared) -> Result<Vec<u8>, String> {
        let Prepared {
            names,
            packed,
            mut sum,
        } = prepared;
        let mut receipts = Vec::with_capacity(entry.place.receipts_size.unwrap_or(0));
        let starts = starts_in(&names);
        let list = &entry.ran.access_list;
        let extras = [&entry.ran.senders[..], &names].concat();
        for receipt in entry.ran.receipts.iter() {
            put_bytes(&mut receipts, receipt);
        }
        let mut fields = entry.header.clone();
        put_u64(&mut fields, entry.place.start);
        put_u64(&mut fields, block.len() as u64);
        put_u64(&mut fields, list.len() as u64);
        if entry.place.has_receipts() {
            put_u64(&mut fields, receipts.len() as u64);
        }
        put_bytes(&mut fields, &starts);
        // The sum of all that is written. The block is in it already.
        let (packed_list, few) = (pack(list), pack(&receipts));
        let parts = [
            packed.as_deref().unwrap_or(block),
            packed_list.as_deref().unwrap_or(list),
            few.as_deref().unwrap_or(&receipts),
            // Hashes don't become smaller.
            &extras,
        ];
        let mut head = Vec::with_capacity(HEAD_SIZE);
        let mut size = HEAD_SIZE;
        for part in parts {
            if part.len() > MOST_PART {
                return Err(format!("{}: a block is too large", self.folder));
            }
            head.extend_from_slice(&(part.len() as u32).to_le_bytes());
            size += part.len();
        }
        for part in &parts[1..] {
            sum.update(part);
        }
        sum.update(&head);
        put_bytes(&mut fields, &sum.hash()[..SUM_SIZE]);
        put_u64(&mut fields, size as u64);
        let mut line = Vec::new();
        put_list(&mut line, &fields);
        self.append(&[&head, parts[0], parts[1], parts[2], parts[3]], &line)
            .map_err(|error| format!("{}: {error}", self.folder))?;
        Ok(starts)
    }

    fn append(&mut self, parts: &[&[u8]], line: &[u8]) -> std::io::Result<()> {
        // If the disk was full in the middle of a line, nobody could read what comes after.
        if self.is_torn {
            self.cut()?;
        }
        // A save can take long or fail while many blocks come, and after a power cut a start checks
        // only the last ones.
        if mark::must_sync(self.written, self.safe.written, CHECKED as u64) {
            self.sync().map_err(std::io::Error::other)?;
        }
        self.is_torn = true;
        self.blocks.seek(SeekFrom::Start(self.end))?;
        let mut size = 0;
        for part in parts {
            self.blocks.write_all(part)?;
            size += part.len() as u64;
        }
        self.index.write_all(line)?;
        self.end += size;
        self.index_end += line.len() as u64;
        self.written += 1;
        self.is_torn = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use super::*;

    /// Opens a folder, and returns all that its index has too.
    fn open(folder: &str) -> (Store, Vec<Record>) {
        let mut records = Vec::new();
        let store = Store::open(folder, None, &[0; 32], |some| {
            records.extend(some);
            Ok(())
        });
        (store.unwrap(), records)
    }

    fn ran(list: &[u8], receipts: &[Vec<u8>], senders: &[[u8; 20]]) -> Ran {
        Ran {
            access_list: Arc::new(list.to_vec()),
            receipts: Arc::new(receipts.to_vec()),
            senders: Arc::new(senders.concat()),
        }
    }

    /// Blocks with and without receipts, and one as an older version has written it, are
    /// the same after the files are opened again.
    #[test]
    fn blocks_with_and_without_receipts() {
        let folder = std::env::temp_dir().join(format!("eth-rattle-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        let folder = folder.to_str().unwrap();
        let transactions = [vec![0x02, 0xc1, 0x01], vec![0x02, 0xc1, 0x02]];
        let names = transactions
            .each_ref()
            .map(|raw| transaction_hash(raw, Fork::Osaka));
        let header = [0xc1, 0x05];
        let block = chain::encode_block(&header, &transactions, None);
        let receipts = [vec![1, 2, 3], vec![4]];
        let (mut store, records) = open(folder);
        assert!(records.is_empty());
        let mut places = Vec::new();
        let ran = ran(&[7; 5], &receipts, &[[1; 20], [2; 20]]);
        for ran in [Some(&ran), None, Some(&ran)] {
            let added = store.add(&header, Fork::Osaka, &block, ran);
            places.push(added.unwrap());
        }
        // The oldest form has neither the receipts nor the hashes, and the one before this
        // version has both and a sum, but packs nothing.
        store.settle().unwrap();
        let mut old_receipts = Vec::new();
        for receipt in &receipts {
            put_bytes(&mut old_receipts, receipt);
        }
        let list = [9; 40];
        for is_oldest in [true, false] {
            let mut files = lock(&store.files).unwrap();
            let mut fields = header.to_vec();
            put_u64(&mut fields, files.end);
            put_u64(&mut fields, block.len() as u64);
            if is_oldest {
                put_u64(&mut fields, 0);
                let mut line = Vec::new();
                put_list(&mut line, &fields);
                files.append(&[&block], &line).unwrap();
                continue;
            }
            put_u64(&mut fields, list.len() as u64);
            put_u64(&mut fields, old_receipts.len() as u64);
            put_bytes(&mut fields, &names.concat());
            let all = [&block[..], &list, &old_receipts].concat();
            put_bytes(&mut fields, &keccak256(&all)[..SUM_SIZE]);
            let mut line = Vec::new();
            put_list(&mut line, &fields);
            files.append(&[&all], &line).unwrap();
        }
        store.end = lock(&store.files).unwrap().end;
        // What comes after them is packed again.
        let last = store.add(&header, Fork::Osaka, &block, Some(&ran));
        drop(store);

        let (mut store, records) = open(folder);
        assert_eq!(records.len(), 6);
        let packed: Vec<bool> = records.iter().map(|it| it.place.is_packed).collect();
        assert_eq!(packed, [true, true, true, false, false, true]);
        let old = store.read(&records[4].place).unwrap();
        assert_eq!((old.block, old.access_list), (block.clone(), list.to_vec()));
        assert_eq!(store.access_list(&records[4].place).unwrap(), list);
        let found = store.receipts(&records[4].place).unwrap().unwrap();
        assert_eq!(found, receipts);
        assert_eq!(records[4].starts.as_ref(), Some(&places[0].1));
        let place = last.unwrap().0;
        assert_eq!(store.receipts(&place).unwrap().unwrap(), receipts);
        for (record, (place, starts)) in records.iter().zip(&places) {
            assert_eq!(starts.len(), 2 * START_SIZE);
            assert_eq!(record.starts.as_ref(), Some(starts));
            assert_eq!(record.place.has_receipts(), place.has_receipts());
            let stored = store.read(&record.place).unwrap();
            let (list, senders) = match place.has_receipts() {
                true => (vec![7; 5], vec![[1; 20], [2; 20]]),
                false => (Vec::new(), Vec::new()),
            };
            assert_eq!((stored.block, stored.access_list), (block.clone(), list));
            let shelf = store.shelf(&record.place).unwrap();
            let (found, extras) = shelf.block_and_extras(&record.place).unwrap();
            assert_eq!((found, extras.senders(2)), (block.clone(), &senders[..]));
            assert_eq!(extras.names(2), names);
            assert_eq!(shelf.extras(&record.place).unwrap().names(2), names);
            let found = store.receipts(&record.place).unwrap();
            assert_eq!(found.is_some(), place.has_receipts());
        }
        assert!(!records[1].place.has_receipts() && !records[3].place.has_receipts());
        assert_eq!(records[3].starts, None);
        // Nobody kept anything else then.
        for record in &records[3..5] {
            let shelf = store.shelf(&record.place).unwrap();
            let (_, extras) = shelf.block_and_extras(&record.place).unwrap();
            assert!(extras.senders(2).is_empty() && extras.names(2).is_empty());
        }
        // Another older version kept only the senders.
        let bytes = [[1; 20], [2; 20]].concat();
        let extras = Extras { bytes };
        assert_eq!(extras.senders(2), [[1; 20], [2; 20]]);
        assert!(extras.names(2).is_empty());
        assert_eq!(store.read(&records[3].place).unwrap().block, block);

        store.clear().unwrap();
        store.sync().unwrap();
        drop(store);
        assert!(open(folder).1.is_empty());
        std::fs::remove_dir_all(folder).unwrap();
    }

    /// Adds small blocks, and returns the headers that are there after the files are opened
    /// again.
    fn reopened(folder: &str) -> Vec<u8> {
        let (_, records) = open(folder);
        records.iter().map(|record| record.header[1]).collect()
    }

    fn add(store: &mut Store, number: u8) {
        let header = [0xc1, number];
        let block = chain::encode_block(&header, &[vec![0x02, 0xc1, number]], None);
        let receipts = [vec![number; 300]];
        store
            .add(
                &header,
                Fork::Osaka,
                &block,
                Some(&ran(&[7; 5], &receipts, &[])),
            )
            .unwrap();
    }

    /// The newest blocks that weren't valid stay, whatever their numbers are, and each is
    /// there once.
    #[test]
    fn keeps_the_newest_bad_blocks() {
        let folder = std::env::temp_dir().join(format!("eth-rattle-bad-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        let folder = folder.to_str().unwrap();
        let (store, _) = open(folder);
        let bad = |index: u8| Payload {
            hash: [index; 32],
            parent_hash: [0; 32],
            number: 1000 - index as u64,
            block: Arc::new(vec![index]),
            access_list: Vec::new(),
            listed: Vec::new(),
            made: chain::Made::default(),
        };
        let most = MOST_BAD as u8;
        for index in 0..most + 5 {
            store.add_bad(&bad(index), "a reason").unwrap();
            store.add_bad(&bad(index), "a reason").unwrap();
        }
        let (store, _) = open(folder);
        // What is there only in part doesn't stay.
        let name = format!("{folder}/bad/{:010}-0-{}", most + 6, to_hex(&[250; 32]));
        std::fs::create_dir(format!("{name}.list.rlp")).unwrap();
        let mut another = bad(250);
        another.number = 0;
        assert!(store.add_bad(&another, "a reason").is_err());
        assert!(std::fs::metadata(format!("{name}.rlp")).is_err());
        let kept = store.bad(1000);
        assert_eq!(kept, (5..most + 5).map(|i| vec![i]).collect::<Vec<_>>());
        assert_eq!(store.bad(2), [[most + 3], [most + 4]]);
        std::fs::remove_dir_all(folder).unwrap();
    }

    /// Blocks from before the last `sync` aren't read at the start, and later ones are checked.
    #[test]
    fn checks_what_came_after_the_state() {
        let folder = std::env::temp_dir().join(format!("eth-rattle-check-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        let folder = folder.to_str().unwrap();
        let (mut store, _) = open(folder);
        for number in 1..=5 {
            add(&mut store, number);
        }
        drop(store);
        let records = open(folder).1;
        assert_eq!(records.len(), 5);
        let file = File::options().write(true).open(blocks_in(folder)).unwrap();
        for index in [1, 3] {
            let end = records[index].place.start + records[index].size - 1;
            file.write_at(&[0xee], end).unwrap();
        }
        let count = |synced: Option<Hash>| {
            let mut count = 0;
            let add = |some: Vec<Record>| {
                count += some.len();
                Ok(())
            };
            Store::open(folder, synced.as_ref(), &[0; 32], add).map(|_| count)
        };
        assert_eq!(count(Some(keccak256(&records[4].header))), Ok(5));
        // Nobody could go on from a state after another block.
        assert!(count(Some([7; 32])).is_err());
        assert_eq!(count(Some(keccak256(&records[2].header))), Ok(3));
        // Without a state, all of them are checked.
        assert_eq!(count(None), Ok(1));
        std::fs::remove_dir_all(folder).unwrap();
    }

    /// If a line before the block of the state on disk is damaged, nothing is cut off.
    #[test]
    fn keeps_blocks_after_a_damaged_line() {
        let folder = std::env::temp_dir().join(format!("eth-rattle-line-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        let folder = folder.to_str().unwrap();
        let (mut store, _) = open(folder);
        for number in 1..=5 {
            add(&mut store, number);
        }
        drop(store);
        let records = open(folder).1;
        let read = || [blocks_in, index_in].map(|path| std::fs::read(path(folder)).unwrap());
        let whole = read();
        let first = keccak256(&records[0].header);
        let try_open = |synced: usize| {
            let mut count = 0;
            let add = |some: Vec<Record>| {
                count += some.len();
                Ok(())
            };
            let hash = keccak256(&records[synced].header);
            Store::open(folder, Some(&hash), &first, add).map(|_| count)
        };
        let line = records[2].place.line as usize;
        // The kind of the line, how long it is, and where its block starts.
        for (at, byte) in [(0, 0x01), (1, 0xff), (4, 0x7f)] {
            let mut index = whole[1].clone();
            index[line + at] = byte;
            std::fs::write(index_in(folder), &index).unwrap();
            let problem = try_open(3).err().unwrap();
            assert!(
                problem.contains(&format!("from byte {line} on")),
                "{problem}"
            );
            assert_eq!(read(), [whole[0].clone(), index]);
            // Those that come after the state are there again soon.
            assert_eq!(try_open(1), Ok(2));
            std::fs::write(blocks_in(folder), &whole[0]).unwrap();
            std::fs::write(index_in(folder), &whole[1]).unwrap();
        }
        // The same if the line of that block itself says something else.
        let mut index = whole[1].clone();
        index[records[3].place.line as usize + 2] ^= 1;
        std::fs::write(index_in(folder), &index).unwrap();
        assert!(try_open(3).is_err());
        assert_eq!(read(), [whole[0].clone(), index]);
        std::fs::write(index_in(folder), &whole[1]).unwrap();
        // The same if the blocks themselves are gone.
        std::fs::write(
            blocks_in(folder),
            &whole[0][..records[3].place.start as usize],
        )
        .unwrap();
        assert!(try_open(3).is_err());
        assert_eq!(read()[1], whole[1]);
        // `clear` was interrupted, or the power has failed after it. The state is still the one
        // after the first block.
        for index in [vec![], vec![0; 20]] {
            std::fs::write(blocks_in(folder), &whole[0]).unwrap();
            std::fs::write(index_in(folder), index).unwrap();
            assert_eq!(try_open(0), Ok(0));
            assert_eq!(read(), [vec![], vec![]]);
        }
        std::fs::remove_dir_all(folder).unwrap();
    }

    /// However many blocks come, a start checks all that may not be on the disk yet.
    #[test]
    fn waits_for_the_disk_at_times() {
        let folder = std::env::temp_dir().join(format!("eth-rattle-sync-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        let folder = folder.to_str().unwrap();
        let (mut store, _) = open(folder);
        let left = |store: &Store| {
            let files = lock(&store.files).unwrap();
            files.written - files.safe.written
        };
        for number in 0..2 * CHECKED {
            add(&mut store, number as u8 & 0x7f);
            assert!(left(&store) <= CHECKED as u64 / 2);
        }
        let waiting = store.start_sync().unwrap();
        add(&mut store, 1);
        waiting.run().unwrap();
        assert_eq!(left(&store), 1);
        add(&mut store, 2);
        drop(store);
        // Nobody knows of those after a start, but all are there.
        let synced = keccak256(&[0xc1, 1]);
        let store = Store::open(folder, Some(&synced), &[0; 32], |_| Ok(())).unwrap();
        assert_eq!(left(&store), 1);
        std::fs::remove_dir_all(folder).unwrap();
    }

    /// The system says only once that it couldn't write something. All since the last time that it
    /// could is written again before anything counts on it.
    #[test]
    fn writes_again_what_may_be_lost() {
        let folder = std::env::temp_dir().join(format!("eth-rattle-lost-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        let folder = folder.to_str().unwrap();
        let (mut store, _) = open(folder);
        add(&mut store, 1);
        store.sync().unwrap();
        let safe = lock(&store.files).unwrap().mark();
        add(&mut store, 2);
        let mut waiting = store.start_sync().unwrap();
        add(&mut store, 3);
        // The system says only to one of them that something is lost.
        store.sync().unwrap();
        waiting.paths[1].push('?');
        assert!(waiting.run().is_err());
        let read = || [blocks_in, index_in].map(|path| std::fs::read(path(folder)).unwrap());
        let whole = read();
        // What was safe isn't touched, so that this shows what is written.
        let zero = |path: fn(&str) -> String, end: u64| {
            let file = File::options().write(true).open(path(folder)).unwrap();
            file.write_all_at(&vec![0; end as usize], 0).unwrap();
        };
        zero(blocks_in, safe.end);
        zero(index_in, safe.index_end);
        let zeroed = read();
        let again = |store: &Store| lock(&store.files).unwrap().again;
        let waiting = store.start_sync().unwrap();
        assert_eq!((again(&store), read()), (2, zeroed));
        waiting.run().unwrap();
        let waiting = store.start_sync().unwrap();
        assert_eq!(again(&store), 2);
        // The same the other way round.
        lock(&store.files).unwrap().is_unsure = true;
        assert!(waiting.run().is_err());
        store.sync().unwrap();
        waiting.run().unwrap();

        // Nor does the next start know what the system has said.
        drop(store);
        for (synced, count) in [(1, 2), (3, 0)] {
            std::fs::write(blocks_in(folder), &whole[0]).unwrap();
            std::fs::write(index_in(folder), &whole[1]).unwrap();
            let synced = keccak256(&[0xc1, synced]);
            let store = Store::open(folder, Some(&synced), &[0; 32], |_| Ok(())).unwrap();
            assert_eq!((again(&store), read()), (count, whole.clone()));
        }
        let (mut store, _) = open(folder);

        // If the system has only the old bytes any more, no state may count on them.
        for path in [blocks_in, index_in] {
            for (at, bytes) in [blocks_in, index_in].iter().zip(&whole) {
                std::fs::write(at(folder), bytes).unwrap();
            }
            {
                let mut files = lock(&store.files).unwrap();
                (files.safe, files.is_unsure) = (safe, true);
            }
            let size = std::fs::metadata(path(folder)).unwrap().len();
            zero(path, size);
            assert!(store.start_sync().err().unwrap().contains("are lost"));
            assert!(store.sync().is_err());
        }
        drop(store);
        std::fs::remove_dir_all(folder).unwrap();
    }

    /// A line can say that its parts have any size.
    #[test]
    fn refuses_impossible_sizes() {
        let mut fields = vec![0xc0];
        for number in [0, u64::MAX, u64::MAX, u64::MAX] {
            put_u64(&mut fields, number);
        }
        put_bytes(&mut fields, &[]);
        let mut line = Vec::new();
        put_list(&mut line, &fields);
        let found = record(&mut Reader::new(&line), 0).ok().unwrap();
        assert_eq!(found.size, u64::MAX);
    }

    /// The power can fail while a part of a line is written. The sum is only that of the block.
    #[test]
    fn drops_blocks_with_another_header() {
        let folder = std::env::temp_dir().join(format!("eth-rattle-head-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        let folder = folder.to_str().unwrap();
        let (mut store, _) = open(folder);
        for number in 1..=5 {
            add(&mut store, number);
        }
        drop(store);
        let records = open(folder).1;
        let mut index = std::fs::read(index_in(folder)).unwrap();
        // Before the header is one byte of the line, and before its number another one.
        let at = records[3].place.line as usize + 2;
        assert_eq!(index[at], 4);
        index[at] = 0;
        std::fs::write(index_in(folder), &index).unwrap();
        assert_eq!(reopened(folder), [1, 2, 3]);
        std::fs::remove_dir_all(folder).unwrap();
    }

    /// When a disk is full, the last line may be there only in part. What comes once there
    /// is room has to be there after a restart.
    #[test]
    fn goes_on_after_a_torn_line() {
        let folder = std::env::temp_dir().join(format!("eth-rattle-torn-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        let folder = folder.to_str().unwrap();
        let (mut store, _) = open(folder);
        add(&mut store, 1);
        add(&mut store, 2);
        // This is what a full disk leaves.
        {
            let mut files = lock(&store.files).unwrap();
            files.index.write_all(&[0xf8, 0x99, 0x01]).unwrap();
            files.is_torn = true;
        }
        add(&mut store, 3);
        add(&mut store, 4);
        drop(store);
        assert_eq!(reopened(folder), [1, 2, 3, 4]);
        std::fs::remove_dir_all(folder).unwrap();
    }

    /// After a power cut, a line can be there without what it names.
    #[test]
    fn drops_blocks_that_never_reached_the_disk() {
        let folder = std::env::temp_dir().join(format!("eth-rattle-cut-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        let folder = folder.to_str().unwrap();
        let (mut store, _) = open(folder);
        for number in 1..=9 {
            add(&mut store, number);
        }
        // The last byte of block 7, which is one of its receipts.
        let (_, records) = open(folder);
        let place = records[7].place;
        {
            let mut files = lock(&store.files).unwrap();
            files.blocks.seek(SeekFrom::Start(place.start - 1)).unwrap();
            let mut last = [0];
            files.blocks.read_exact(&mut last).unwrap();
            files.blocks.seek(SeekFrom::Start(place.start - 1)).unwrap();
            files.blocks.write_all(&[!last[0]]).unwrap();
        }
        drop(store);
        assert_eq!(reopened(folder), [1, 2, 3, 4, 5, 6]);

        let (mut store, _) = open(folder);
        add(&mut store, 10);
        drop(store);
        assert_eq!(reopened(folder), [1, 2, 3, 4, 5, 6, 10]);
        std::fs::remove_dir_all(folder).unwrap();
    }

    /// The three decisions of a start, named exactly: where nothing is sure to be on the disk,
    /// how many whole lines stay, and when a cut may lose nothing.
    #[test]
    fn decides_what_a_start_keeps() {
        assert_eq!(restart::safe_at(None, 5), 0);
        assert_eq!(restart::safe_at(Some(0), 5), 1);
        assert_eq!(restart::safe_at(Some(4), 5), 5);
        // Outside the last lines, nothing counts on it.
        assert_eq!(restart::safe_at(Some(5), 5), 0);
        assert_eq!(restart::safe_at(Some(usize::MAX), 5), 0);
        assert_eq!(restart::whole_prefix(&[]), 0);
        assert_eq!(restart::whole_prefix(&[true, true, false, true]), 2);
        assert_eq!(restart::whole_prefix(&[true, true]), 2);
        assert_eq!(restart::whole_prefix(&[false]), 0);
        // The block of the state on disk is before the cut, or the first block, or before
        // the last lines.
        assert!(restart::may_cut(Some(3), 4, false, false));
        assert!(!restart::may_cut(Some(3), 3, false, false));
        assert!(!restart::may_cut(None, 4, false, false));
        assert!(restart::may_cut(None, 4, true, false));
        assert!(restart::may_cut(None, 4, false, true));
    }

    /// What a wait for the disk leaves of the safe mark, named exactly, and when a block
    /// has to wait for the disk.
    #[test]
    fn decides_what_a_wait_leaves() {
        let mark = |written: u64| Mark {
            end: 10 * written,
            index_end: 3 * written,
            written,
        };
        let (safe, before, now) = (mark(4), mark(2), mark(9));
        // A sync that worked takes the mark to the newer one, and nothing is unsure.
        assert_eq!(
            mark::settled(true, false, &safe, &before, &now),
            Some((now, false))
        );
        assert_eq!(
            mark::settled(true, false, &now, &before, &safe),
            Some((now, false))
        );
        // A sync that failed takes it back to what it was when the last wait began.
        assert_eq!(
            mark::settled(false, false, &safe, &before, &now),
            Some((before, true))
        );
        assert_eq!(
            mark::settled(false, true, &safe, &before, &now),
            Some((before, true))
        );
        // Nothing counts on the files while the system may have lost something.
        assert_eq!(mark::settled(true, true, &safe, &before, &now), None);
        // Half the lines a start checks are the most that come without a sync.
        assert!(!mark::must_sync(511, 0, 1024));
        assert!(mark::must_sync(512, 0, 1024));
        assert!(mark::must_sync(3 * CHECKED as u64, 1, CHECKED as u64));
        assert!(!mark::must_sync(3, 3, CHECKED as u64));
    }

    /// A start keeps the block of the state on disk however the files look, and cuts them at
    /// the first line after it that isn't whole. Before that block it cuts nothing.
    #[test]
    fn keeps_the_block_of_the_state() {
        let folder = std::env::temp_dir().join(format!("eth-rattle-state-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        let folder = folder.to_str().unwrap();
        let (mut store, _) = open(folder);
        for number in 1..=6 {
            add(&mut store, number);
        }
        drop(store);
        let records = open(folder).1;
        let read = || [blocks_in, index_in].map(|path| std::fs::read(path(folder)).unwrap());
        let whole = read();
        let hash = |at: usize| keccak256(&records[at].header);
        let (first, state) = (hash(0), hash(3));
        // How many lines a start keeps with the state after the fourth block, or whether it
        // refuses because that would lose the block of the state.
        let count = |synced: Option<&Hash>| -> Result<usize, String> {
            let mut count = 0;
            let each = |some: Vec<Record>| {
                count += some.len();
                Ok(())
            };
            Store::open(folder, synced, &first, each).map(|_| count)
        };
        let restore = || {
            std::fs::write(blocks_in(folder), &whole[0]).unwrap();
            std::fs::write(index_in(folder), &whole[1]).unwrap();
        };

        // The block file ends in a block after the state's, or a line there is torn, or a
        // block there isn't whole: the files end where that line starts.
        for kept in 4..6 {
            let (end, line) = (records[kept].place.start, records[kept].place.line);
            std::fs::write(blocks_in(folder), &whole[0][..end as usize + 3]).unwrap();
            assert_eq!(count(Some(&state)), Ok(kept));
            assert_eq!(
                (read()[0].len(), read()[1].len()),
                (end as usize, line as usize)
            );
            restore();
            let mut index = whole[1].clone();
            index[line as usize + 1] = 0xff;
            std::fs::write(index_in(folder), &index).unwrap();
            assert_eq!(count(Some(&state)), Ok(kept));
            assert_eq!(
                (read()[0].len(), read()[1].len()),
                (end as usize, line as usize)
            );
            restore();
            let mut blocks = whole[0].clone();
            blocks[end as usize + 3] ^= 0xff;
            std::fs::write(blocks_in(folder), &blocks).unwrap();
            assert_eq!(count(Some(&state)), Ok(kept));
            assert_eq!(
                (read()[0].len(), read()[1].len()),
                (end as usize, line as usize)
            );
            restore();
        }
        // The block file ends before the state's block, or a line before it is torn. That
        // would lose the block of the state, so nothing is cut off and the node can't start.
        for kept in [0, 2, 3] {
            let (end, line) = (records[kept].place.start, records[kept].place.line);
            std::fs::write(blocks_in(folder), &whole[0][..end as usize]).unwrap();
            let problem = count(Some(&state)).err().unwrap();
            assert!(
                problem.contains(&format!("from byte {line} on")),
                "{problem}"
            );
            assert_eq!(
                (read()[0].len(), read()[1].len()),
                (end as usize, whole[1].len())
            );
            restore();
            let mut index = whole[1].clone();
            index[line as usize + 1] = 0xff;
            std::fs::write(index_in(folder), &index).unwrap();
            assert!(count(Some(&state)).is_err());
            assert_eq!(read(), [whole[0].clone(), index]);
            restore();
        }
        // The state is after the last block, or after one with nothing damaged after it.
        assert_eq!(count(Some(&hash(5))), Ok(6));
        assert_eq!(count(Some(&state)), Ok(6));
        // The state is after a block that isn't there, and a cut would lose it.
        let mut blocks = whole[0].clone();
        let at = records[4].place.start as usize + 3;
        blocks[at] ^= 0xff;
        std::fs::write(blocks_in(folder), &blocks).unwrap();
        assert!(count(Some(&[7; 32])).is_err());
        assert_eq!(read()[0].len(), whole[0].len());
        restore();
        // The state is after the first block, and nothing is left of the index: the caller adds
        // it again, whatever the other file holds.
        std::fs::write(index_in(folder), []).unwrap();
        assert_eq!(count(Some(&first)), Ok(0));
        assert_eq!(read(), [vec![], vec![]]);
        std::fs::write(blocks_in(folder), &whole[0]).unwrap();
        assert!(count(Some(&hash(1))).is_err());
        assert_eq!(read()[0].len(), whole[0].len());
        std::fs::remove_dir_all(folder).unwrap();
    }

    /// The block of the state is before the last lines a start checks. It has to be before
    /// the damaged place then, and that is looked for in the whole index.
    #[test]
    fn finds_the_state_before_the_last_lines() {
        let folder = std::env::temp_dir().join(format!("eth-rattle-before-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        let folder = folder.to_str().unwrap();
        let (mut store, _) = open(folder);
        let count = CHECKED + 100;
        for number in 0..count as u16 {
            let header = [0xc2, (number >> 8) as u8, (number & 0xff) as u8];
            let block = chain::encode_block(&header, &[vec![0x02, 0xc1, 1]], None);
            store
                .add(&header, Fork::Osaka, &block, Some(&ran(&[7; 5], &[], &[])))
                .unwrap();
        }
        drop(store);
        let records = open(folder).1;
        assert_eq!(records.len(), count);
        assert!(records[10].place.line < records[count - CHECKED].place.line);
        let read = || [blocks_in, index_in].map(|path| std::fs::read(path(folder)).unwrap());
        let whole = read();
        let first = keccak256(&records[0].header);
        let state = keccak256(&records[10].header);
        let count = |synced: Option<&Hash>| -> Result<usize, String> {
            let mut count = 0;
            let each = |some: Vec<Record>| {
                count += some.len();
                Ok(())
            };
            Store::open(folder, synced, &first, each).map(|_| count)
        };
        let restore = || {
            std::fs::write(blocks_in(folder), &whole[0]).unwrap();
            std::fs::write(index_in(folder), &whole[1]).unwrap();
        };
        // Nothing is damaged: all stay.
        assert_eq!(count(Some(&state)), Ok(records.len()));
        // A line of the last thousand is torn, or a block there isn't whole: the rest goes,
        // and the block of the state is found before the damaged place.
        for kept in [CHECKED + 60, CHECKED + 90] {
            let (end, line) = (records[kept].place.start, records[kept].place.line);
            let mut index = whole[1].clone();
            index[line as usize + 1] = 0xff;
            std::fs::write(index_in(folder), &index).unwrap();
            assert_eq!(count(Some(&state)), Ok(kept));
            assert_eq!(
                (read()[0].len(), read()[1].len()),
                (end as usize, line as usize)
            );
            restore();
            let mut blocks = whole[0].clone();
            blocks[end as usize + 3] ^= 0xff;
            std::fs::write(blocks_in(folder), &blocks).unwrap();
            assert_eq!(count(Some(&state)), Ok(kept));
            assert_eq!(
                (read()[0].len(), read()[1].len()),
                (end as usize, line as usize)
            );
            restore();
        }
        // A line before the block of the state is torn: nothing is cut off.
        let line = records[5].place.line as usize;
        let mut index = whole[1].clone();
        index[line + 1] = 0xff;
        std::fs::write(index_in(folder), &index).unwrap();
        assert!(
            count(Some(&state))
                .err()
                .unwrap()
                .contains(&format!("from byte {line} on"))
        );
        assert_eq!(read(), [whole[0].clone(), index]);
        std::fs::remove_dir_all(folder).unwrap();
    }

    /// Blocks that a thread writes while others go on are the same as those that somebody has
    /// waited for, and one that isn't valid leaves nothing.
    #[test]
    fn writes_blocks_apart() {
        let folder = std::env::temp_dir().join(format!("eth-rattle-apart-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        let [one, two] = ["one", "two"].map(|name| folder.join(name).display().to_string());
        let (mut store, _) = open(&one);
        let (mut wanted, _) = open(&two);
        let mut places = Vec::new();
        let (mut hashes, mut taken) = (Vec::new(), Vec::new());
        for number in 0..60u8 {
            let header = [0xc1, number];
            let raw = [vec![2; 1 + 700 * number as usize], vec![3, number]];
            let block = Arc::new(chain::encode_block(&header, &raw, None));
            let receipts = Arc::new(vec![vec![number; 300], vec![1], vec![number], vec![1; 56]]);
            let ran = ran(&[number; 9], &receipts, &[[number; 20], [1; 20]]);
            store
                .begin_block(number as u64, &block, Fork::Osaka)
                .unwrap();
            if number % 7 == 3 {
                store.give_up();
                continue;
            }
            // Whoever needs older ones meanwhile doesn't stop it.
            taken.extend(store.take_written());
            if let Some(place) = places.last() {
                assert_eq!(store.read(place).unwrap().access_list.len(), 9);
            }
            let place = store.end_block(header.to_vec(), &ran).unwrap();
            let (same, found) = wanted
                .add(&header, Fork::Osaka, &block, Some(&ran))
                .unwrap();
            assert_eq!(place.start, same.start);
            hashes.push((number as u64, found));
            if number % 4 == 0 {
                let stored = store.read(&place).unwrap();
                assert_eq!(
                    (&stored.block, stored.access_list),
                    (&*block, vec![number; 9])
                );
                assert_eq!(store.receipts(&place).unwrap().unwrap(), *receipts);
            }
            places.push(place);
        }
        taken.extend(store.take_written());
        assert_eq!(taken, hashes);
        assert!(store.take_written().is_empty());
        drop((store, wanted));
        for path in [blocks_in, index_in] {
            let read = |folder: &str| std::fs::read(path(folder)).unwrap();
            assert_eq!(read(&one), read(&two));
        }
        assert_eq!(open(&one).1.len(), places.len());
        std::fs::remove_dir_all(folder).unwrap();
    }

    /// The files of an older version move into a folder, also if that was interrupted.
    #[test]
    fn moves_the_files_of_an_older_version() {
        let folder = std::env::temp_dir().join(format!("eth-rattle-move-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        let folder = folder.to_str().unwrap();
        let (mut store, _) = open(folder);
        for number in 1..=5 {
            add(&mut store, number);
        }
        store.sync().unwrap();
        drop(store);
        let (blocks, new) = (format!("{folder}/blocks"), format!("{folder}/blocks.new"));
        for moved in 0..3 {
            // As it was, but for the first files, which have moved already.
            std::fs::rename(&blocks, &new).unwrap();
            if moved < 2 {
                std::fs::rename(format!("{new}/all"), &blocks).unwrap();
            }
            if moved < 1 {
                std::fs::rename(format!("{new}/index"), format!("{folder}/index")).unwrap();
                // An older version didn't have this one.
                std::fs::remove_file(format!("{new}/head")).unwrap();
                std::fs::remove_dir(&new).unwrap();
            }
            assert_eq!(open(folder).1.len(), 5, "{moved}");
            assert!(!std::path::Path::new(&new).exists());
        }
        // This is what an older version does first.
        assert!(super::open(&blocks).is_err());
        std::fs::remove_dir_all(folder).unwrap();
    }

    /// A block that can't be written stays until it can, and no other comes before it.
    #[test]
    fn tries_again_to_write_a_block() {
        let folder = std::env::temp_dir().join(format!("eth-rattle-again-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        let folder = folder.to_str().unwrap();
        let (mut store, _) = open(folder);
        add(&mut store, 1);
        let path = index_in(folder);
        // Nobody can write to a file that is only open for reading.
        let real = {
            let mut files = lock(&store.files).unwrap();
            std::mem::replace(&mut files.index, File::open(&path).unwrap())
        };
        let block = Arc::new(chain::encode_block(&[0xc1, 2], &[vec![2, 0xc1, 2]], None));
        store.begin_block(2, &block, Fork::Osaka).unwrap();
        let ran = ran(&[7; 5], &[], &[[3; 20]]);
        let place = store.end_block(vec![0xc1, 2], &ran).unwrap();
        for _ in 0..3 {
            assert!(store.begin_block(3, &block, Fork::Osaka).is_err());
            assert!(store.read(&place).is_err());
            assert!(store.take_written().is_empty());
        }
        lock(&store.files).unwrap().index = real;
        assert_eq!(store.read(&place).unwrap().block, *block);
        assert_eq!(store.take_written()[0].0, 2);
        add(&mut store, 3);
        drop(store);
        assert_eq!(reopened(folder), [1, 2, 3]);
        std::fs::remove_dir_all(folder).unwrap();
    }

    /// Parts of all sizes come back as they were, whether packing makes them smaller or not,
    /// and take less room if it does.
    #[test]
    fn packs_each_part() {
        let folder = std::env::temp_dir().join(format!("eth-rattle-pack-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        let folder = folder.to_str().unwrap();
        let (mut store, _) = open(folder);
        let mut random = 1u32;
        let mut noise = |size: usize| -> Vec<u8> {
            let mut out = Vec::new();
            for _ in 0..size {
                random = random.wrapping_mul(0x41c64e6d).wrapping_add(12345);
                out.push((random >> 24) as u8);
            }
            out
        };
        let mut all = Vec::new();
        for size in [0, 1, 5, 60, 300, 5000, 70_000] {
            for kind in 0..4 {
                let bytes = |is_even: bool, noise: &mut dyn FnMut(usize) -> Vec<u8>| match is_even {
                    true => vec![0; size],
                    false => noise(size),
                };
                let raw = [&[2][..], &bytes(kind & 1 == 0, &mut noise)].concat();
                let block = chain::encode_block(&[0xc1, 1], &[raw], None);
                let list = bytes(kind & 2 == 0, &mut noise);
                let receipts = vec![bytes(kind == 0, &mut noise), vec![1; size / 7]];
                let (end, ran) = (store.end, ran(&list, &receipts, &[]));
                let added = store.add(&[0xc1, 1], Fork::Osaka, &block, Some(&ran));
                let (place, _) = added.unwrap();
                assert_eq!(place.start, end);
                // With the hash of its transaction.
                let most = place.size() + HEAD_SIZE as u64 + 32;
                assert!(store.end - end <= most);
                if kind == 0 && size >= 300 {
                    assert!(store.end - end < most / 3);
                }
                all.push((place, block, list, receipts));
            }
        }
        for is_new in [true, false] {
            if !is_new {
                drop(store);
                store = open(folder).0;
            }
            for (place, block, list, receipts) in &all {
                let stored = store.read(place).unwrap();
                assert!(stored.block == *block && stored.access_list == *list);
                assert!(store.access_list(place).unwrap() == *list);
                assert!(store.receipts(place).unwrap().unwrap() == *receipts);
            }
        }

        // Sizes that can't be, and bytes that aren't packed ones.
        let place = all[all.len() - 4].0;
        for (at, bytes) in [
            (0, [0xff; 4]),
            (4, [0xff; 4]),
            (HEAD_SIZE as u64, [0xff; 4]),
        ] {
            let mut files = lock(&store.files).unwrap();
            files
                .blocks
                .seek(SeekFrom::Start(place.start + at))
                .unwrap();
            let mut old = [0; 4];
            files.blocks.read_exact(&mut old).unwrap();
            for (is_bad, bytes) in [(true, bytes), (false, old)] {
                files
                    .blocks
                    .seek(SeekFrom::Start(place.start + at))
                    .unwrap();
                files.blocks.write_all(&bytes).unwrap();
                drop(files);
                assert_eq!(store.read(&place).is_err(), is_bad, "{at}");
                files = lock(&store.files).unwrap();
            }
        }
        drop(store);
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn knows_the_size_of_receipts() {
        let mut all = Vec::new();
        let mut encoded = Vec::new();
        for length in [0, 1, 2, 55, 56, 57, 255, 256, 257, 65535, 65536, 65537] {
            for first in [0, 0x7f, 0x80, 0xff] {
                let mut receipt = vec![3; length];
                receipt.iter_mut().take(1).for_each(|byte| *byte = first);
                put_bytes(&mut encoded, &receipt);
                all.push(receipt);
                assert_eq!(size_of(&all), encoded.len());
            }
        }
    }
}
