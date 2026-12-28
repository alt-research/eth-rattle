// Read-only structural checks. Never open a Disk for inspection: its recovery
// path may truncate the log and unlink files before the caller sees them.
use super::{
    BUCKET_SIZE, HEAD_SIZE, Hash, PREFIX, SLOTS, STEP, Slot, Table, first_at, key_of, layout,
    near_slot, read_at, read_head, read_pieces, size_of, slot_at, table_path, u64_at, used_slots,
};
use std::fs::File;
use std::io::Error;
use std::sync::Arc;

pub struct Inspection {
    pub version: u64,
    pub anchor: Hash,
    pub progress_bytes: u64,
    pub pieces: u64,
    pub buckets: u64,
    pub end: u64,
}

pub fn inspect(folder: &str) -> Result<Inspection, String> {
    Ok(inspect_with_index(folder, false)?.0)
}

/// Only deep inspection builds a read-only index for following references.
pub fn inspect_with_index(
    folder: &str,
    deep: bool,
) -> Result<(Inspection, Option<ReadIndex>), String> {
    let name = format!("{folder}/head");
    let fail = |e: Error| format!("{name}: {e}");
    let head = File::open(&name).map_err(fail)?;
    let len = size_of(&head).map_err(fail)?;
    // The rest of the label is opaque Snap progress. Don't allocate it.
    let n = std::cmp::min(len, (HEAD_SIZE + 32) as u64) as usize;
    let mut raw = vec![0; n];
    super::read_at(&head, 0, &mut raw).map_err(fail)?;
    let (summary, label) = read_head(&raw)
        .ok_or_else(|| format!("{name}: unknown format or damaged header at byte 0"))?;
    let mut anchor = [0; 32];
    if label.len() < anchor.len() {
        return Err(format!(
            "{name}: incomplete block hash at byte {}",
            n - label.len()
        ));
    }
    anchor.copy_from_slice(&label[..32]);
    let progress_bytes = len - (n - label.len() + 32) as u64;
    if summary.base < STEP
        || summary.base > summary.end
        || summary.base % STEP != 0
        || summary.merged % STEP != 0
        || summary.end % STEP != 0
    {
        return Err(format!("{name}: invalid piece boundaries"));
    }

    let path = table_path(folder, summary.table);
    let table = File::open(&path).map_err(|e| format!("{path}: {e}"))?;
    let actual = size_of(&table).map_err(|e| format!("{path}: {e}"))?;
    if Some(actual) != layout::table_size(summary.buckets) {
        return Err(format!("{path}: wrong table length {actual}"));
    }
    let path = format!("{folder}/pieces-{}", summary.pieces);
    let pieces = File::open(&path).map_err(|e| format!("{path}: {e}"))?;
    let actual = size_of(&pieces).map_err(|e| format!("{path}: {e}"))?;
    if actual != summary.end {
        return Err(format!(
            "{path}: length {actual}, committed end {}",
            summary.end
        ));
    }
    let mut at = STEP;
    let mut starts = Marks::default();
    let mut tail = Vec::new();
    let before = read_pieces(
        &pieces,
        &mut at,
        summary.merged,
        None,
        if deep { Some(&mut starts) } else { None },
    )
    .map_err(|e| format!("{path}: byte {at}: {e}"))?;
    // add_again writes copies for position hints without making new slots.
    // Deep mode checks that every unindexed copy also has an indexed name.
    if before < summary.count {
        return Err(format!(
            "{name}: table covers {} entries, found {before}",
            summary.count
        ));
    }
    let after = read_pieces(
        &pieces,
        &mut at,
        summary.end,
        if deep { Some(&mut tail) } else { None },
        if deep { Some(&mut starts) } else { None },
    )
    .map_err(|e| format!("{path}: byte {at}: {e}"))?;
    let report = Inspection {
        version: u64_at(&raw, 0) >> 32,
        anchor,
        progress_bytes,
        pieces: before + after,
        buckets: summary.buckets,
        end: summary.end,
    };
    if !deep {
        return Ok((report, None));
    }
    tail.sort();
    // A sparse prefix sum maps file offsets to dense piece numbers for
    // the reachability walk. One extra word per 8 KiB of the file.
    let mut counts = Vec::new();
    let mut count = 0;
    for (i, word) in starts.0.iter().enumerate() {
        if i % 8 == 0 {
            counts.push(count);
        }
        count += word.count_ones() as usize;
    }
    let mut index = ReadIndex {
        counts,
        table: Table {
            file: Arc::new(table),
            buckets: summary.buckets,
        },
        pieces,
        starts,
        tail,
        end: summary.end,
        merged: summary.merged,
        slots: summary.count,
        stale: 0,
        copies: before - summary.count,
        pending: after,
    };
    index
        .verify_table()
        .map_err(|e| format!("table-{}: {e}", summary.table))?;
    Ok((report, Some(index)))
}

// One bit per aligned offset, grown as actual records are read. A plausible
// length and hash in the middle of a payload are not a record boundary.
#[derive(Default)]
pub(super) struct Marks(Vec<u64>);

impl Marks {
    fn has(&self, at: u64) -> bool {
        let bit = at / STEP;
        at.is_multiple_of(STEP)
            && self
                .0
                .get((bit / 64) as usize)
                .is_some_and(|word| *word & (1 << (bit % 64)) != 0)
    }

    pub(super) fn insert(&mut self, at: u64) {
        let bit = at / STEP;
        let i = (bit / 64) as usize;
        if i >= self.0.len() {
            self.0.resize(i + 1, 0);
        }
        self.0[i] |= 1 << (bit % 64);
    }
}

pub struct Piece {
    pub hash: Hash,
    pub bytes: Vec<u8>,
    pub next: u64,
}

/// Only reads files named in the saved head. No recovery, merge or mmap.
pub struct ReadIndex {
    table: Table,
    pieces: File,
    starts: Marks,
    counts: Vec<usize>,
    tail: Vec<Slot>,
    end: u64,
    merged: u64,
    pub slots: u64,
    pub stale: u64,
    pub copies: u64,
    pub pending: u64,
}

/// A bad length is recoverable when an indexed copy exists. Distinguish
/// this from an offset which no longer names this hash.
pub enum Hint {
    Hit(u64),
    WrongLength,
    Miss,
}

impl ReadIndex {
    fn prefix(&self, at: u64) -> Result<(Hash, u32), String> {
        let mut bytes = [0; PREFIX];
        read_at(&self.pieces, at, &mut bytes).map_err(|e| format!("pieces at byte {at}: {e}"))?;
        let size = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let mut hash = [0; 32];
        hash.copy_from_slice(&bytes[4..]);
        Ok((hash, size))
    }

    fn verify_table(&mut self) -> Result<(), String> {
        let mut bytes = vec![0; BUCKET_SIZE];
        let n = self.table.buckets;
        // Start just after a non-full bucket, so the run ending at bucket
        // zero includes any full buckets at the high end of the table.
        let mut start = 0;
        let mut full = n;
        for bucket in 0..n {
            self.table
                .read(bucket, &mut bytes)
                .map_err(|e| e.to_string())?;
            if used_slots(&bytes) < SLOTS {
                start = self.table.after(bucket);
                full = 0;
                break;
            }
        }
        let mut seen = Marks::default();
        let mut live = 0;
        let mut bucket = start;
        for _ in 0..n {
            self.table
                .read(bucket, &mut bytes)
                .map_err(|e| e.to_string())?;
            let used = used_slots(&bytes);
            for i in 0..SLOTS {
                let slot = slot_at(&bytes, i);
                let at = slot.start();
                let fail = |why: &str| format!("bucket {bucket} slot {i}, byte {at}: {why}");
                if i >= used {
                    if slot.place != 0 || slot.key != 0 {
                        return Err(fail("nonzero data at or after empty slot"));
                    }
                    continue;
                }
                if !layout::probe_reaches(self.table.bucket_of(slot.key), bucket, n, full) {
                    return Err(fail("lookup stops before this bucket"));
                }
                // Legacy tables can retain entries past the commit after
                // a crash. Never count those toward the committed slots.
                if at >= STEP && !layout::fits_piece(at, slot.size() as u64, self.end) {
                    self.stale += 1;
                    continue;
                }
                if at >= self.merged || !self.starts.has(at) {
                    return Err(fail("not a merged piece boundary"));
                }
                let (hash, size) = self.prefix(at)?;
                if size as usize != slot.size() || key_of(&hash) != slot.key {
                    return Err(fail("piece size or hash prefix mismatch"));
                }
                if seen.has(at) {
                    return Err(fail("duplicate piece position"));
                }
                seen.insert(at);
                live += 1;
            }
            full = if used == SLOTS { full + 1 } else { 0 };
            bucket = self.table.after(bucket);
        }
        if live != self.slots {
            return Err(format!(
                "expected {} live slots, found {live} ({} stale)",
                self.slots, self.stale
            ));
        }
        if self.copies != 0 {
            let mut at = STEP;
            while at < self.merged {
                if self.starts.has(at) && !seen.has(at) {
                    let (hash, _) = self.prefix(at)?;
                    if self.find(&hash)?.is_none() {
                        return Err(format!("unindexed piece at byte {at} has no indexed copy"));
                    }
                }
                at += STEP;
            }
        }
        Ok(())
    }

    /// A hint is advisory, but must identify the whole piece, even for
    /// different hashes with the same table key.
    pub fn hint(&self, hash: &Hash, place: u64) -> Result<Hint, String> {
        // Read only the prefix when a real offset has a length extending
        // beyond the file. That is still a wrong length, not a bad offset.
        let at = near_slot(hash, place).start();
        let boundary = self.starts.has(at);
        if !boundary && layout::hint_start(place, self.end).is_none() {
            return Ok(Hint::Miss);
        }
        let (name, size) = self.prefix(at)?;
        if name != *hash {
            return Ok(Hint::Miss);
        }
        if !layout::hint_length(place, size) {
            return Ok(Hint::WrongLength);
        }
        if !boundary {
            return Err(format!(
                "place {place} at byte {at}: matching prefix inside a piece"
            ));
        }
        Ok(Hint::Hit(at))
    }

    pub fn hinted(&self, hash: &Hash, place: u64) -> Result<Option<u64>, String> {
        match self.hint(hash, place)? {
            Hint::Hit(at) => Ok(Some(at)),
            Hint::WrongLength | Hint::Miss => Ok(None),
        }
    }

    /// Use the hint only for a complete match. Never mask a read error.
    pub fn locate(&self, hash: &Hash, near: u64) -> Result<Option<u64>, String> {
        match self.hinted(hash, near)? {
            Some(at) => Ok(Some(at)),
            None => self.find(hash),
        }
    }

    /// Mirror lookup after restart, including the not-yet-merged log.
    pub fn find(&self, hash: &Hash) -> Result<Option<u64>, String> {
        let key = key_of(hash);
        let mut i = first_at(&self.tail, key);
        while i < self.tail.len() && self.tail[i].key == key {
            if let Some(at) = self.hinted(hash, self.tail[i].place)? {
                return Ok(Some(at));
            }
            i += 1;
        }
        let mut bytes = vec![0; BUCKET_SIZE];
        let mut bucket = self.table.bucket_of(key);
        for _ in 0..self.table.buckets {
            self.table
                .read(bucket, &mut bytes)
                .map_err(|e| e.to_string())?;
            for i in 0..SLOTS {
                let slot = slot_at(&bytes, i);
                if slot.place == 0 {
                    return Ok(None);
                }
                if slot.key == key {
                    if let Some(at) = self.hinted(hash, slot.place)? {
                        return Ok(Some(at));
                    }
                }
            }
            bucket = self.table.after(bucket);
        }
        Ok(None)
    }

    pub fn piece(&self, at: u64) -> Result<Piece, String> {
        if !self.starts.has(at) {
            return Err(format!("pieces at byte {at}: not a piece boundary"));
        }
        let (hash, size) = self.prefix(at)?;
        let next = layout::piece_end(at, size, self.end)
            .ok_or_else(|| format!("pieces at byte {at}: invalid size"))?;
        let mut bytes = vec![0; size as usize];
        read_at(&self.pieces, at + PREFIX as u64, &mut bytes)
            .map_err(|e| format!("pieces at byte {at}: {e}"))?;
        Ok(Piece { hash, bytes, next })
    }

    /// Index of a validated piece in physical order.
    pub fn ordinal(&self, at: u64) -> Result<usize, String> {
        if !self.starts.has(at) {
            return Err(format!("pieces at byte {at}: not a piece boundary"));
        }
        let bit = (at / STEP) as usize;
        let group = bit / 512;
        let mut count = self.counts[group];
        for i in group * 8..bit / 64 {
            count += self.starts.0[i].count_ones() as usize;
        }
        let mask = (1u64 << (bit % 64)) - 1;
        Ok(count + (self.starts.0[bit / 64] & mask).count_ones() as usize)
    }

    pub fn total_slots(&self) -> u64 {
        self.table.buckets * SLOTS as u64
    }

    pub fn first(&self) -> u64 {
        STEP
    }
}
