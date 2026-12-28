// A read-only view of exactly one saved root. Nothing here invokes
// Flat::open, which can recover the log and remove unrelated generations.
use super::{Base, Found, HEAD_SIZE, Hash, Head, Key, Secret, base_path, history, log};
use std::collections::HashMap;
use std::io::{Error, ErrorKind};

pub enum Inspection {
    Absent,
    NoHead,
    Stale {
        base_root: Hash,
        toward: Option<Hash>,
    },
    Ready(Snapshot),
}

pub struct Snapshot {
    base: Base,
    changes: HashMap<Key, Option<Vec<u8>>>,
    pub entries: u64,
    pub base_root: Hash,
    pub base_number: u64,
    pub first_log: u64,
    pub last_log: Option<u64>,
}

impl Snapshot {
    pub fn account(&self, address: &Hash) -> Result<Option<Vec<u8>>, String> {
        self.value(&Key::of(&self.base.secret(), &[address]))
    }

    pub fn slot(&self, address: &Hash, slot: &Hash) -> Result<Option<Vec<u8>>, String> {
        self.value(&Key::of(&self.base.secret(), &[address, slot]))
    }

    fn value(&self, key: &Key) -> Result<Option<Vec<u8>>, String> {
        if let Some(value) = self.changes.get(key) {
            return Ok(value.clone());
        }
        match self.base.get(key) {
            Found::Value(bytes) => Ok(Some(bytes)),
            Found::Absent => Ok(None),
            Found::Unknown => Err(String::from("flat: unreadable base page")),
        }
    }
}

/// Normal recovery can discard a torn suffix. Inspection must report it
/// and leave the file intact. Complete records ahead of the root are fine.
fn checked_log(path: &str, secret: &Secret) -> Result<Vec<log::Record>, Error> {
    let size = std::fs::metadata(path)?.len();
    if size > 1 << 30 {
        return Err(Error::from(ErrorKind::InvalidData));
    }
    let records = log::read(path, secret)?;
    if records.last().map_or(0, |r| r.end) != size {
        return Err(Error::from(ErrorKind::InvalidData));
    }
    Ok(records)
}

pub fn inspect(folder: &str, root: &Hash) -> Result<Inspection, String> {
    if !std::fs::exists(folder).map_err(|e| format!("{folder}: {e}"))? {
        return Ok(Inspection::Absent);
    }
    let path = format!("{folder}/head");
    if !std::fs::exists(&path).map_err(|e| format!("{path}: {e}"))? {
        return Ok(Inspection::NoHead);
    }
    let len = std::fs::metadata(&path)
        .map_err(|e| format!("{path}: {e}"))?
        .len();
    if len != HEAD_SIZE as u64 && len != (HEAD_SIZE + 32) as u64 {
        return Err(format!("{path}: invalid head size"));
    }
    let head = Head::read(folder)
        .map_err(|e| format!("{path}: {e}"))?
        .ok_or_else(|| format!("{path}: invalid version or checksum"))?;
    let Some(history) = history(folder, &head, root, checked_log)
        .map_err(|e| format!("{folder}: invalid or unreadable flat log: {e}"))?
    else {
        return Ok(Inspection::Stale {
            base_root: head.root,
            toward: head.toward,
        });
    };
    let path = base_path(folder, head.base);
    let base = Base::inspect(&path, head.pages, head.secret)
        .map_err(|e| format!("{path} or its filter: {e}"))?;
    let entries = base
        .inspect_entries(&history.newest)
        .map_err(|e| format!("{path}: {e}"))?
        + history
            .newest
            .values()
            .filter(|value| value.is_some())
            .count() as u64;
    Ok(Inspection::Ready(Snapshot {
        base,
        changes: history.newest,
        entries,
        base_root: head.root,
        base_number: head.base,
        first_log: head.log,
        last_log: history.last.map(|(n, _)| n),
    }))
}
