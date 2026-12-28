// Says which keys the base doesn't have, without a look at their pages. Most of the slots that
// a block asks for and no block before it has are empty, such as the balance of somebody who
// gets a token for the first time.
//
// This is a Bloom filter in a file of its own, with a small block for each page of the base:
// each key whose place is on that page has some bits there. If one of them isn't set, there is
// no such key. The file is small enough to stay in the memory that the system keeps for files.
//
// Bits are only ever set, so a key that has gone still seems to be there. That costs a read.
// The other way round would be wrong: whoever adds a key to the base has to wait until its bits
// are on the disk, before nobody else has the key any more. A block with a wrong sum says
// nothing, as a page does.
//
// ethrex has such a filter for the slots of the contracts that are used most.

use std::fs::{File, OpenOptions};
use std::io::{Error, ErrorKind};
use std::os::unix::fs::FileExt;

use crate::key::{Key, Secret, u64_at};
use crate::page::sum_of;

/// A sum, and then the bits. With this, one in about 70 keys that aren't there seems to be.
pub(crate) const BLOCK_SIZE: usize = 128;
const START: usize = 8;
const BITS: u64 = (BLOCK_SIZE - START) as u64 * 8;
/// How many bits each key has.
const EACH: u32 = 6;
/// How much is read at once by somebody who goes through all.
const AT_ONCE: usize = 1 << 20;

#[derive(Debug)]
pub(crate) struct Filter {
    file: File,
    blocks: u64,
    secret: Secret,
}

/// The first half of the key says which block it belongs to, so these come from the other one.
fn bit(key: &Key, i: u32) -> usize {
    let part = (key.low >> (10 * i)) % 1024;
    (part * BITS / 1024) as usize
}

fn has(block: &[u8], key: &Key) -> bool {
    (0..EACH).all(|i| {
        let bit = bit(key, i);
        block[START + bit / 8] & (1 << (bit % 8)) != 0
    })
}

fn is_whole(block: &[u8], secret: &Secret, at: u64) -> bool {
    u64_at(block, 0) == sum_of(&block[START..BLOCK_SIZE], secret, at)
}

/// Sets the bits of a key in a block.
pub(crate) fn set(block: &mut [u8], key: &Key) {
    for i in 0..EACH {
        let bit = bit(key, i);
        block[START + bit / 8] |= 1 << (bit % 8);
    }
}

/// Puts the sum in, after all changes.
pub(crate) fn seal(block: &mut [u8], secret: &Secret, at: u64) {
    let sum = sum_of(&block[START..BLOCK_SIZE], secret, at).to_le_bytes();
    block[..START].copy_from_slice(&sum);
}

impl Filter {
    /// A new file. Until its blocks have been written, they say nothing.
    pub(crate) fn new(path: &str, blocks: u64, secret: Secret) -> Result<Filter, Error> {
        File::create(path)?.set_len(blocks * BLOCK_SIZE as u64)?;
        Filter::open(path, blocks, secret, false)
    }

    pub(crate) fn open(
        path: &str,
        blocks: u64,
        secret: Secret,
        read_only: bool,
    ) -> Result<Filter, Error> {
        let file = if read_only {
            File::open(path)?
        } else {
            OpenOptions::new().read(true).write(true).open(path)?
        };
        if file.metadata()?.len() != blocks * BLOCK_SIZE as u64 {
            return Err(Error::from(ErrorKind::InvalidData));
        }
        Ok(Filter {
            file,
            blocks,
            secret,
        })
    }

    pub(crate) fn check_block(&self, at: u64) -> Result<(), Error> {
        let mut block = [0; BLOCK_SIZE];
        self.file
            .read_exact_at(&mut block, at * BLOCK_SIZE as u64)?;
        if !is_whole(&block, &self.secret, at) {
            return Err(Error::from(ErrorKind::InvalidData));
        }
        Ok(())
    }

    /// Whether the base may have a key whose place is on this page.
    pub(crate) fn may_have(&self, page: u64, key: &Key) -> bool {
        let mut block = [0; BLOCK_SIZE];
        let read = self
            .file
            .read_exact_at(&mut block, page * BLOCK_SIZE as u64);
        read.is_err() || !is_whole(&block, &self.secret, page) || has(&block, key)
    }

    /// Adds keys whose place is on this page. Only one thread may do that for each page.
    pub(crate) fn add<'a>(
        &self,
        page: u64,
        keys: impl Iterator<Item = &'a Key>,
    ) -> Result<(), Error> {
        let mut block = [0; BLOCK_SIZE];
        let mut is_read = false;
        let mut is_changed = false;
        for key in keys {
            if !is_read {
                self.file
                    .read_exact_at(&mut block, page * BLOCK_SIZE as u64)?;
                if !is_whole(&block, &self.secret, page) {
                    // Nobody knows which keys it had, so it goes on to say nothing.
                    return Ok(());
                }
                is_read = true;
            }
            if !has(&block, key) {
                set(&mut block, key);
                is_changed = true;
            }
        }
        if !is_changed {
            return Ok(());
        }
        seal(&mut block, &self.secret, page);
        self.write(page, &block)
    }

    /// Writes the blocks from this page on, which have their sums.
    pub(crate) fn write(&self, page: u64, blocks: &[u8]) -> Result<(), Error> {
        self.file.write_all_at(blocks, page * BLOCK_SIZE as u64)
    }

    pub(crate) fn sync(&self) -> Result<(), Error> {
        self.file.sync_data()
    }

    pub(crate) fn cut(&self) {
        let _ = self.file.set_len(0);
    }

    /// Reads all of it, so that the system has it in memory.
    pub(crate) fn warm(&self) {
        let size = self.blocks * BLOCK_SIZE as u64;
        let mut bytes = vec![0; AT_ONCE];
        let mut at = 0;
        while at < size {
            let count = std::cmp::min(AT_ONCE as u64, size - at) as usize;
            if self.file.read_exact_at(&mut bytes[..count], at).is_err() {
                return;
            }
            at += count as u64;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: Secret = Secret {
        first: 5,
        second: 6,
    };

    fn key(i: u64) -> Key {
        Key::of(&SECRET, &[&i.to_le_bytes()])
    }

    fn path(name: &str) -> String {
        let folder = std::env::temp_dir();
        format!("{}/filter-{name}-{}", folder.display(), std::process::id())
    }

    /// As many keys for each page as in a new base of slots.
    #[test]
    fn knows_all_keys_and_few_others() {
        let path = path("all");
        let filter = Filter::new(&path, 3, SECRET).unwrap();
        // Nothing is known of a block that nobody has written.
        assert!(filter.may_have(1, &key(1)));
        let mut blocks = [0; 3 * BLOCK_SIZE];
        for (at, block) in blocks.chunks_mut(BLOCK_SIZE).enumerate() {
            seal(block, &SECRET, at as u64);
        }
        filter.write(0, &blocks).unwrap();
        assert!(!filter.may_have(1, &key(1)));
        for i in 0..104 {
            filter.add(1, [key(i), key(i / 2)].iter()).unwrap();
        }
        assert!((0..104).all(|i| filter.may_have(1, &key(i))));
        let wrong = (1000..11_000)
            .filter(|i| filter.may_have(1, &key(*i)))
            .count();
        assert!(wrong > 50 && wrong < 250, "{wrong}");
        assert!(!filter.may_have(0, &key(1)) && !filter.may_have(2, &key(1)));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_damaged_block_says_nothing() {
        let path = path("damaged");
        let filter = Filter::new(&path, 2, SECRET).unwrap();
        let mut block = [0; BLOCK_SIZE];
        seal(&mut block, &SECRET, 1);
        filter.write(1, &block).unwrap();
        filter.add(1, [key(1)].iter()).unwrap();
        assert!(!filter.may_have(1, &key(2)));
        filter.file.write_all_at(&[1], 128 + 77).unwrap();
        assert!(filter.may_have(1, &key(2)));
        // It stays so, whatever comes to it.
        filter.add(1, [key(3)].iter()).unwrap();
        assert!(filter.may_have(1, &key(2)) && filter.may_have(1, &key(3)));
        // The block of another page isn't right here either.
        filter.write(0, &block).unwrap();
        assert!(filter.may_have(0, &key(2)));
        std::fs::remove_file(path).unwrap();
    }
}
