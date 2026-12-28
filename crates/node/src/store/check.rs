// Inspect a stopped node or a consistent snapshot. Do not use Store::open
// or Disk::open here: opening for recovery changes the files.
mod compare;
mod deep;

use super::{
    Extras, HEAD_SIZE, MOST_LINE, MOST_PART, Record, START_SIZE, SUM_SIZE, parse_record, sizes_of,
    unpack,
};
use chain::{Config, Header, decode_block, transaction_hash};
use evm::{Fork, Hash};
use hashes::Keccak;
use rlp::Reader;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufReader, Error, Read, Seek, SeekFrom};

use crate::show::{object, text};
use json::Json;

fn number(value: u64) -> Json {
    Json::Number(value.to_string())
}

/// Completed sections remain available when a later stage fails. A null
/// section was not completed. Never turn an unchecked root into a pass.
pub struct CheckReport {
    deep: bool,
    stage: &'static str,
    structure: Json,
    table: Json,
    hints: Json,
    state: Json,
    flat: Json,
}

impl CheckReport {
    pub fn new(deep: bool) -> Self {
        Self {
            deep,
            stage: "genesis",
            structure: Json::Null,
            table: Json::Null,
            hints: Json::Null,
            state: Json::Null,
            flat: object(vec![("status", text("not_checked"))]),
        }
    }

    pub fn argument_error(deep: bool) -> String {
        let mut report = Self::new(deep);
        report.stage = "arguments";
        report.json(Some("invalid check-db arguments"))
    }

    pub fn json(&self, error: Option<&str>) -> String {
        let problem = match error {
            Some(message) => object(vec![
                ("stage", text(self.stage)),
                ("message", text(message)),
            ]),
            None => Json::Null,
        };
        json::write(&object(vec![
            ("schema_version", number(1)),
            ("mode", text(if self.deep { "deep" } else { "basic" })),
            ("ok", Json::Bool(error.is_none())),
            ("error", problem),
            ("structure", self.structure.clone()),
            ("table", self.table.clone()),
            ("hints", self.hints.clone()),
            ("state", self.state.clone()),
            ("flat", self.flat.clone()),
        ]))
    }

    pub fn inspect(
        &mut self,
        config: &Config,
        first: &Header,
        folder: &str,
    ) -> Result<String, String> {
        *self = Self::new(self.deep);
        scan(config, first, folder, self)
    }
}

/// Bound the memory used by one index entry, including its transaction hashes.
const MAX_RECORD: u64 = MOST_LINE as u64;

fn input(path: &str) -> Result<(BufReader<File>, u64), String> {
    let fail = |e: Error| format!("{path}: {e}");
    let mut file = File::open(path).map_err(fail)?;
    let size = file.seek(SeekFrom::End(0)).map_err(fail)?;
    file.seek(SeekFrom::Start(0)).map_err(fail)?;
    Ok((BufReader::new(file), size))
}

// Read a single RLP list. The same canonical decoder as on startup checks
// the prefix and every field after we have bounded the record length.
fn read_line(file: &mut BufReader<File>, left: u64, buf: &mut Vec<u8>) -> Result<(), String> {
    let mut prefix = [0; 9];
    let fail = |e: Error| e.to_string();
    file.read_exact(&mut prefix[..1]).map_err(fail)?;
    let tag = prefix[0];
    if tag < 0xc0 {
        return Err(String::from("expected a list"));
    }
    let mut n = 1;
    let mut length = (tag - 0xc0) as u64;
    if tag > 0xf7 {
        n += (tag - 0xf7) as usize;
        file.read_exact(&mut prefix[1..n]).map_err(fail)?;
        length = 0;
        for &b in &prefix[1..n] {
            length = (length << 8) | b as u64;
        }
    }
    if length > MAX_RECORD || n as u64 > left || length > left - n as u64 {
        return Err(String::from("incomplete or oversized record"));
    }
    buf.clear();
    buf.extend_from_slice(&prefix[..n]);
    buf.resize(n + length as usize, 0);
    file.read_exact(&mut buf[n..]).map_err(fail)
}

/// The index has prefixes, but only the block tells us the actual count.
/// Extras can be empty, addresses, hashes, or all addresses followed by all hashes.
fn check_transactions(
    item: &Record,
    block: &[u8],
    extras: Extras,
    fork: Fork,
    first: bool,
) -> Result<(), String> {
    let transactions = if first && block.is_empty() {
        Vec::new()
    } else {
        let body = decode_block(block).map_err(|_| String::from("invalid block encoding"))?;
        if body.header != item.header {
            return Err(String::from("block header differs from index"));
        }
        body.transactions
    };
    let count = transactions.len();
    if !disk::extras_fit(count as u64, extras.bytes.len() as u64) {
        return Err(String::from("wrong extras length"));
    }
    let names = extras.names(count);
    let Some(prefixes) = &item.starts else {
        if item.place.is_packed {
            return Err(String::from("missing transaction hash prefixes"));
        }
        return Ok(());
    };
    if prefixes.len() != count * START_SIZE {
        return Err(String::from("wrong transaction hash prefix length"));
    }
    for (i, raw) in transactions.iter().enumerate() {
        let hash = transaction_hash(raw, fork);
        if prefixes[i * START_SIZE..(i + 1) * START_SIZE] != hash[..START_SIZE] {
            return Err(format!("transaction {i} differs from index prefix"));
        }
        if !names.is_empty() && names[i] != hash {
            return Err(format!("wrong transaction hash in extras at {i}"));
        }
    }
    Ok(())
}

/// The checksum covers the bytes as stored. The packed header is hashed last.
fn check_body(
    blocks: &mut BufReader<File>,
    item: &Record,
    fork: Fork,
    first: bool,
    buf: &mut [u8],
) -> Result<(), String> {
    let mut digest = Keccak::new();
    let place = &item.place;
    let fail = |e: Error| e.to_string();
    let mut block = Vec::new();
    let mut extras = Extras::default();
    if place.is_packed {
        if item.size < HEAD_SIZE as u64 {
            return Err(String::from("short packed header"));
        }
        let mut head = [0; HEAD_SIZE];
        blocks.read_exact(&mut head).map_err(fail)?;
        let stored = sizes_of(&head);
        let physical = stored
            .iter()
            .fold(HEAD_SIZE as u64, |n, size| n + *size as u64);
        if physical != item.size {
            return Err(String::from("packed length mismatch"));
        }
        let sizes = [
            place.block_size,
            place.access_list_size,
            place.receipts_size.unwrap_or(0),
            stored[3],
        ];
        for (i, &n) in stored.iter().enumerate() {
            if n > sizes[i] || sizes[i] > MOST_PART {
                return Err(format!("wrong size for part {i}"));
            }
            let mut part = vec![0; n];
            blocks.read_exact(&mut part).map_err(fail)?;
            digest.update(&part);
            let bytes =
                unpack(part, sizes[i]).ok_or_else(|| format!("damaged compressed part {i}"))?;
            match i {
                0 => block = bytes,
                3 => extras.bytes = bytes,
                _ => (),
            }
        }
        digest.update(&head);
    } else {
        if place.block_size > MOST_PART || place.block_size as u64 > item.size {
            return Err(String::from("wrong legacy block length"));
        }
        block.resize(place.block_size, 0);
        blocks.read_exact(&mut block).map_err(fail)?;
        if item.sum.is_some() {
            digest.update(&block);
        }
        let mut left = item.size - place.block_size as u64;
        while left > 0 {
            let count = std::cmp::min(left, buf.len() as u64) as usize;
            blocks.read_exact(&mut buf[..count]).map_err(fail)?;
            if item.sum.is_some() {
                digest.update(&buf[..count]);
            }
            left -= count as u64;
        }
    }
    if let Some(expected) = &item.sum {
        if digest.hash()[..SUM_SIZE] != expected[..] {
            return Err(String::from("checksum mismatch"));
        }
    } else if place.is_packed {
        return Err(String::from("missing packed checksum"));
    }
    check_transactions(item, &block, extras, fork, first)
}

/// Match Node::find_older_states. The anchor can precede the tip and
/// index order need not follow parents. Only keep headers in the retention
/// window, then follow exact parent hashes, stopping at an unexecuted block.
fn ancestors(
    index: &mut BufReader<File>,
    size: u64,
    config: &Config,
    anchor: &Header,
) -> Result<Vec<(u64, Hash)>, String> {
    let mut roots = Vec::new();
    if anchor.number == 0 {
        return Ok(roots);
    }
    let least = anchor.number.saturating_sub(crate::node::KEPT_STATES);
    let mut window = BTreeMap::new();
    index
        .seek(SeekFrom::Start(0))
        .map_err(|e| format!("index: {e}"))?;
    let mut data = Vec::new();
    let mut line = 0;
    while line < size {
        read_line(index, size - line, &mut data)
            .map_err(|e| format!("index at byte {line}: {e}"))?;
        let item = parse_record(&mut Reader::new(&data), line, true)
            .map_err(|e| format!("index at byte {line}: {e:?}"))?;
        let (header, _) = Header::decode(&item.header, config)
            .map_err(|e| format!("index at byte {line}: invalid header: {e:?}"))?;
        if header.number >= least
            && header.number < anchor.number
            && (line == 0 || item.place.has_receipts())
        {
            window.insert(
                header.hash,
                (header.number, header.parent_hash, header.state_root),
            );
        }
        line += data.len() as u64;
    }
    let mut number = anchor.number;
    let mut parent = anchor.parent_hash;
    while number > least {
        let Some(&(height, next, root)) = window.get(&parent) else {
            break;
        };
        if height != number - 1 {
            return Err(format!(
                "index: unexpected parent height {height} below {number}"
            ));
        }
        roots.push((height, root));
        number = height;
        parent = next;
    }
    Ok(roots)
}

/// Verify file structure and report data that could not be checked.
pub fn check_db(config: &Config, first: &Header, folder: &str) -> Result<String, String> {
    inspect_db(config, first, folder, false)
}

/// Hold the same lock across structural checks and the optional state walk.
pub fn inspect_db(
    config: &Config,
    first: &Header,
    folder: &str,
    deep: bool,
) -> Result<String, String> {
    CheckReport::new(deep).inspect(config, first, folder)
}

fn scan(
    config: &Config,
    first: &Header,
    folder: &str,
    report: &mut CheckReport,
) -> Result<String, String> {
    report.stage = "lock";
    let path = format!("{folder}/lock");
    let lock = File::open(&path).map_err(|e| format!("{path}: {e}"))?;
    if lock.try_lock().is_err() {
        return Err(format!(
            "{path}: cannot lock a live or unavailable database"
        ));
    }
    report.stage = "tries";
    let (state, table) = disk::inspect_with_index(&format!("{folder}/tries"), report.deep)?;
    if let Some(index) = &table {
        report.table = object(vec![
            ("slots", number(index.total_slots())),
            ("live", number(index.slots)),
            ("stale", number(index.stale)),
            ("copies", number(index.copies)),
            ("pending", number(index.pending)),
        ]);
    }
    report.stage = "blocks";
    let moving = format!("{folder}/blocks.new");
    if std::fs::exists(&moving).map_err(|e| format!("{moving}: {e}"))? {
        return Err(format!("{moving}: unfinished directory migration"));
    }
    let path = format!("{folder}/blocks");
    let layout = std::fs::metadata(&path).map_err(|e| format!("{path}: {e}"))?;
    let (index_path, blocks_path) = if layout.is_dir() {
        (super::index_in(folder), super::blocks_in(folder))
    } else {
        (format!("{folder}/index"), path)
    };
    let (mut index, size) = input(&index_path)?;
    let (mut blocks, limit) = input(&blocks_path)?;
    let genesis = first.encode(crate::node::fork_of(config, first)?);
    let mut data = Vec::new();
    let mut buf = vec![0; 65536];
    let mut count = 0u64;
    let mut unchecked = 0u64;
    let mut packed = 0u64;
    let mut line = 0;
    let mut end = 0;
    let mut anchor = None;
    while line < size {
        read_line(&mut index, size - line, &mut data)
            .map_err(|e| format!("index at byte {line}: {e}"))?;
        let item = parse_record(&mut Reader::new(&data), line, true)
            .map_err(|e| format!("index at byte {line}: {e:?}"))?;
        if line == 0 && item.header != genesis {
            return Err(String::from("index at byte 0: genesis mismatch"));
        }
        let (header, rules) = Header::decode(&item.header, config)
            .map_err(|e| format!("index at byte {line}: invalid header: {e:?}"))?;
        if header.hash == state.anchor {
            anchor = Some(header);
        }
        let next =
            disk::record_end(item.place.start, end, item.size, 0, 0, limit).ok_or_else(|| {
                format!("index at byte {line}: invalid blocks range, expected byte {end}")
            })?;
        check_body(&mut blocks, &item, rules.fork, line == 0, &mut buf)
            .map_err(|e| format!("{blocks_path} at byte {end}: {e}"))?;
        if item.place.is_packed {
            packed += 1;
        }
        if item.sum.is_none() {
            unchecked += 1;
        }
        end = next;
        line += data.len() as u64;
        count += 1;
    }
    if count == 0 {
        return Err(String::from("index at byte 0: missing genesis record"));
    }
    if end != limit {
        return Err(format!(
            "blocks at byte {end}: unindexed tail of {} bytes",
            limit - end
        ));
    }
    let Some(anchor) = anchor else {
        return Err(String::from(
            "tries/head: saved block is missing from the index",
        ));
    };
    report.structure = object(vec![
        ("records", number(count)),
        ("packed", number(packed)),
        ("index_bytes", number(size)),
        ("blocks_bytes", number(limit)),
        ("without_checksums", number(unchecked)),
        ("disk_version", number(state.version)),
        ("buckets", number(state.buckets)),
        ("pieces", number(state.pieces)),
        ("committed_end", number(state.end)),
        ("snap_bytes", number(state.progress_bytes)),
        ("saved_block", number(anchor.number)),
        ("block_hash", crate::show::data(&anchor.hash)),
        ("state_root", crate::show::data(&anchor.state_root)),
    ]);
    let details = match table {
        Some(table) => {
            let older = if state.progress_bytes == 0 {
                ancestors(&mut index, size, config, &anchor)?
            } else {
                Vec::new()
            };
            let details = deep::check(
                &table,
                &state,
                anchor.number,
                &anchor.state_root,
                &older,
                report,
            )?;
            report.stage = "flat";
            let flat = compare::check(folder, &table, &anchor.state_root, report)?;
            format!("{details}\n{flat}\nnot checked: older history, sender identities or execution")
        }
        None => String::from(
            "not checked: flat state, trie contents, table entries, state roots, sender identities or execution",
        ),
    };
    Ok(format!(
        "structure OK: {} records ({} packed), {} index bytes, {} blocks bytes, {} records without checksums\n\
         tries: v{}, {} buckets, {} pieces, committed end {}, {} Snap progress bytes\n\
         {details}",
        count,
        packed,
        size,
        limit,
        unchecked,
        state.version,
        state.buckets,
        state.pieces,
        state.end,
        state.progress_bytes
    ))
}
