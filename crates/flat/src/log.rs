// What has changed since the state that the base has, for a start after a crash. Each record
// has all changes from one saved state to a later one, with the roots of both. If the tries
// couldn't be saved then, the next record is from the same state as the one before.
//
// A record is on the disk before the tries say that they have its state. So the state that
// they have always has its record, but there can be more after that, which nobody needs.

use std::fs::{File, OpenOptions};
use std::io::{Error, ErrorKind, Read};
use std::os::unix::fs::FileExt;

use crate::Hash;
use crate::base::Change;
use crate::key::{Key, Secret, u64_at};
use crate::page::{MOST_VALUE, PREFIX, sum_of};

/// The size of what follows, and its sum.
const HEAD_SIZE: usize = 16;
const ROOT_SIZE: usize = 32;
/// The length of a value that isn't there any more.
const GONE: u8 = 255;

pub(crate) struct Record {
    pub(crate) from: Hash,
    pub(crate) root: Hash,
    pub(crate) changes: Vec<Change>,
    /// Where it ends in its file.
    pub(crate) end: u64,
}

pub(crate) struct Log {
    file: File,
    end: u64,
}

impl Log {
    /// Opens a log, or makes one, and cuts it off after `end`.
    pub(crate) fn open(path: &str, end: u64) -> Result<Log, Error> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        file.set_len(end)?;
        file.sync_all()?;
        Ok(Log { file, end })
    }

    /// How many bytes it has.
    pub(crate) fn size(&self) -> u64 {
        self.end
    }

    /// Gives back the room on the disk.
    pub(crate) fn cut(&self) {
        let _ = self.file.set_len(0);
    }

    /// Adds a record, which is on the disk when this returns. Says how many bytes it has.
    pub(crate) fn add(
        &mut self,
        secret: &Secret,
        from: &Hash,
        root: &Hash,
        changes: &[Change],
    ) -> Result<u64, Error> {
        let mut bytes = vec![0; HEAD_SIZE];
        bytes.extend_from_slice(from);
        bytes.extend_from_slice(root);
        for change in changes {
            bytes.extend_from_slice(&change.key.high.to_le_bytes());
            bytes.extend_from_slice(&change.key.low.to_le_bytes());
            match &change.value {
                Some(value) if value.len() <= MOST_VALUE => {
                    bytes.push(value.len() as u8);
                    bytes.extend_from_slice(value);
                }
                Some(_) => return Err(Error::from(ErrorKind::InvalidInput)),
                None => bytes.push(GONE),
            }
        }
        let size = (bytes.len() - HEAD_SIZE) as u64;
        let sum = sum_of(&bytes[HEAD_SIZE..], secret, self.end);
        bytes[..8].copy_from_slice(&size.to_le_bytes());
        bytes[8..HEAD_SIZE].copy_from_slice(&sum.to_le_bytes());
        self.file.write_all_at(&bytes, self.end)?;
        self.file.sync_data()?;
        self.end += bytes.len() as u64;
        Ok(bytes.len() as u64)
    }
}

/// The records of a log, up to the first that isn't whole.
pub(crate) fn read(path: &str, secret: &Secret) -> Result<Vec<Record>, Error> {
    let mut bytes = Vec::new();
    File::open(path)?.read_to_end(&mut bytes)?;
    let mut records = Vec::new();
    let mut at = 0;
    while bytes.len() - at >= HEAD_SIZE + 2 * ROOT_SIZE {
        let size = u64_at(&bytes, at);
        let start = at + HEAD_SIZE;
        if size < 2 * ROOT_SIZE as u64 || size > (bytes.len() - start) as u64 {
            break;
        }
        let end = start + size as usize;
        if sum_of(&bytes[start..end], secret, at as u64) != u64_at(&bytes, at + 8) {
            break;
        }
        let mut from = [0; ROOT_SIZE];
        from.copy_from_slice(&bytes[start..start + ROOT_SIZE]);
        let mut root = [0; ROOT_SIZE];
        root.copy_from_slice(&bytes[start + ROOT_SIZE..start + 2 * ROOT_SIZE]);
        let Some(changes) = read_changes(&bytes[start + 2 * ROOT_SIZE..end]) else {
            break;
        };
        records.push(Record {
            from,
            root,
            changes,
            end: end as u64,
        });
        at = end;
    }
    Ok(records)
}

fn read_changes(bytes: &[u8]) -> Option<Vec<Change>> {
    let mut changes = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        if bytes.len() - at < PREFIX {
            return None;
        }
        let key = Key {
            high: u64_at(bytes, at),
            low: u64_at(bytes, at + 8),
        };
        let size = bytes[at + 16];
        at += PREFIX;
        let value = if size == GONE {
            None
        } else {
            let end = at + size as usize;
            if end > bytes.len() {
                return None;
            }
            let value = bytes[at..end].to_vec();
            at = end;
            Some(value)
        };
        changes.push(Change { key, value });
    }
    Some(changes)
}
