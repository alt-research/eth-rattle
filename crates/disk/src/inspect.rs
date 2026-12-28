// Read-only structural checks. Never open a Disk for inspection: its recovery
// path may truncate the log and unlink files before the caller sees them.
use super::{HEAD_SIZE, Hash, STEP, layout, read_head, read_pieces, size_of, table_path, u64_at};
use std::fs::File;
use std::io::Error;

pub struct Inspection {
    pub version: u64,
    pub anchor: Hash,
    pub progress_bytes: u64,
    pub pieces: u64,
    pub buckets: u64,
    pub end: u64,
}

pub fn inspect(folder: &str) -> Result<Inspection, String> {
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
    let before = read_pieces(&pieces, &mut at, summary.merged, None)
        .map_err(|e| format!("{path}: byte {at}: {e}"))?;
    if before != summary.count {
        return Err(format!(
            "{name}: table covers {} entries, found {before}",
            summary.count
        ));
    }
    let after = read_pieces(&pieces, &mut at, summary.end, None)
        .map_err(|e| format!("{path}: byte {at}: {e}"))?;
    Ok(Inspection {
        version: u64_at(&raw, 0) >> 32,
        anchor,
        progress_bytes,
        pieces: before + after,
        buckets: summary.buckets,
        end: summary.end,
    })
}
