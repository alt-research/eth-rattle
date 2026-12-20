// What a node keeps in its folder:
//
// - `blocks` has each block, its access list and then its receipts, one block
//   after another.
// - `index` has, for each of them in the same order, the header, where the block
//   is, and the hashes of its transactions.
// - `tries` is a folder with the state after a finalized block, and what is left of
//   the states before it. `crates/disk` says how. A restart has to run only the
//   blocks since.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};

use chain::{decode_block, transaction_hash};
use evm::Fork;
use rlp::{Reader, RlpError, put_bytes, put_list, put_u64};

/// Where a block is in the file.
#[derive(Clone, Copy, Debug)]
pub struct Place {
    start: u64,
    block_size: usize,
    access_list_size: usize,
    /// Nothing for a block that this node hasn't run, or that an older version has
    /// written, which didn't keep the receipts.
    receipts_size: Option<usize>,
}

impl Place {
    pub fn has_receipts(&self) -> bool {
        self.receipts_size.is_some()
    }

    /// How many bytes there are in all.
    fn size(&self) -> u64 {
        let receipts = self.receipts_size.unwrap_or(0) as u64;
        self.block_size as u64 + self.access_list_size as u64 + receipts
    }
}

/// A line of the index.
pub struct Record {
    pub header: Vec<u8>,
    pub place: Place,
    /// Of its transactions, one hash after another. Nothing if the client that
    /// wrote this didn't keep them.
    pub hashes: Option<Vec<u8>>,
}

/// A block as the file has it.
pub struct Stored {
    pub block: Vec<u8>,
    /// Empty before Amsterdam.
    pub access_list: Vec<u8>,
}

/// The hashes of a block's transactions, one after another.
pub fn hashes_of(block: &[u8], fork: Fork) -> Vec<u8> {
    let mut out = Vec::new();
    if let Ok(body) = decode_block(block) {
        for raw in &body.transactions {
            out.extend_from_slice(&transaction_hash(raw, fork));
        }
    }
    out
}

pub struct Store {
    folder: String,
    blocks: File,
    index: File,
    /// Where the next block goes.
    end: u64,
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

fn record(reader: &mut Reader) -> Result<Record, RlpError> {
    let mut fields = reader.list()?;
    let header = fields.raw()?.to_vec();
    let mut place = Place {
        start: fields.u64()?,
        block_size: fields.u64()? as usize,
        access_list_size: fields.u64()? as usize,
        receipts_size: None,
    };
    let mut hashes = None;
    if !fields.is_empty() {
        // The size of the receipts, if there are any, and the hashes after it.
        let mut next = fields.raw()?;
        if !fields.is_empty() {
            place.receipts_size = Some(Reader::new(next).u64()? as usize);
            next = fields.raw()?;
        }
        hashes = Some(Reader::new(next).bytes()?.to_vec());
    }
    fields.finish()?;
    Ok(Record {
        header,
        place,
        hashes,
    })
}

impl Store {
    /// Opens the files in a folder, which it makes if there is none, and returns
    /// what the index has.
    pub fn open(folder: &str) -> Result<(Store, Vec<Record>), String> {
        std::fs::create_dir_all(folder).map_err(|error| format!("{folder}: {error}"))?;
        let mut blocks = open(&format!("{folder}/blocks"))?;
        let mut index = open(&format!("{folder}/index"))?;
        let fail = |error: std::io::Error| format!("{folder}: {error}");
        let size = blocks.seek(SeekFrom::End(0)).map_err(fail)?;
        let mut bytes = Vec::new();
        index.read_to_end(&mut bytes).map_err(fail)?;

        // The last lines may be incomplete, or their blocks, if the node was
        // stopped while it wrote them.
        let mut records = Vec::new();
        let mut reader = Reader::new(&bytes);
        let mut good = 0;
        let mut end = 0;
        while !reader.is_empty() {
            let next = match record(&mut reader) {
                Ok(next) => next,
                Err(_) => break,
            };
            let sizes = next.place.size();
            if next.place.start != end || end + sizes > size {
                break;
            }
            end += sizes;
            good = bytes.len() - reader.rest().len();
            records.push(next);
        }
        let mut store = Store {
            folder: String::from(folder),
            blocks,
            index,
            end,
        };
        store.cut(good as u64).map_err(fail)?;
        Ok((store, records))
    }

    /// Cuts off what comes after the good part of both files.
    fn cut(&mut self, index_size: u64) -> std::io::Result<()> {
        self.index.set_len(index_size)?;
        self.index.seek(SeekFrom::Start(index_size))?;
        self.blocks.set_len(self.end)?;
        Ok(())
    }

    /// Empties both files.
    pub fn clear(&mut self) -> Result<(), String> {
        self.end = 0;
        self.cut(0)
            .map_err(|error| format!("{}: {error}", self.folder))
    }

    /// Makes sure that all of it stays, even if the computer stops.
    pub fn sync(&self) -> Result<(), String> {
        self.blocks
            .sync_all()
            .and_then(|_| self.index.sync_all())
            .map_err(|error| format!("{}: {error}", self.folder))
    }

    /// Adds a block, without receipts if it hasn't been run.
    pub fn add(
        &mut self,
        header: &[u8],
        fork: Fork,
        block: &[u8],
        access_list: &[u8],
        receipts: Option<&[Vec<u8>]>,
    ) -> Result<(Place, Vec<u8>), String> {
        let hashes = hashes_of(block, fork);
        let mut encoded = Vec::new();
        for receipt in receipts.unwrap_or_default() {
            put_bytes(&mut encoded, receipt);
        }
        let place = Place {
            start: self.end,
            block_size: block.len(),
            access_list_size: access_list.len(),
            receipts_size: receipts.map(|_| encoded.len()),
        };
        let mut fields = header.to_vec();
        put_u64(&mut fields, place.start);
        put_u64(&mut fields, block.len() as u64);
        put_u64(&mut fields, access_list.len() as u64);
        if receipts.is_some() {
            put_u64(&mut fields, encoded.len() as u64);
        }
        put_bytes(&mut fields, &hashes);
        let mut line = Vec::new();
        put_list(&mut line, &fields);
        let mut bytes = block.to_vec();
        bytes.extend_from_slice(access_list);
        bytes.extend_from_slice(&encoded);
        self.append(&bytes, &line)
            .map_err(|error| format!("{}: {error}", self.folder))?;
        Ok((place, hashes))
    }

    fn append(&mut self, bytes: &[u8], line: &[u8]) -> std::io::Result<()> {
        self.blocks.seek(SeekFrom::Start(self.end))?;
        self.blocks.write_all(bytes)?;
        self.index.write_all(line)?;
        self.end += bytes.len() as u64;
        Ok(())
    }

    pub fn read(&mut self, place: &Place) -> Result<Stored, String> {
        let mut stored = Stored {
            block: vec![0; place.block_size],
            access_list: vec![0; place.access_list_size],
        };
        self.fill(place.start, &mut stored)
            .map_err(|error| format!("{}: {error}", self.folder))?;
        Ok(stored)
    }

    /// The encoded receipts of a block, if they were kept.
    pub fn receipts(&mut self, place: &Place) -> Result<Option<Vec<Vec<u8>>>, String> {
        let size = match place.receipts_size {
            Some(size) => size,
            None => return Ok(None),
        };
        let mut bytes = vec![0; size];
        let start = place.start + place.block_size as u64 + place.access_list_size as u64;
        self.blocks
            .seek(SeekFrom::Start(start))
            .and_then(|_| self.blocks.read_exact(&mut bytes))
            .map_err(|error| format!("{}: {error}", self.folder))?;
        let damaged = |error: RlpError| format!("{}: receipts are damaged: {error:?}", self.folder);
        let mut reader = Reader::new(&bytes);
        let mut out = Vec::new();
        while !reader.is_empty() {
            out.push(reader.bytes().map_err(damaged)?.to_vec());
        }
        Ok(Some(out))
    }

    fn fill(&mut self, start: u64, stored: &mut Stored) -> std::io::Result<()> {
        self.blocks.seek(SeekFrom::Start(start))?;
        self.blocks.read_exact(&mut stored.block)?;
        self.blocks.read_exact(&mut stored.access_list)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Blocks with and without receipts, and one as an older version has written it, are
    /// the same after the files are opened again.
    #[test]
    fn blocks_with_and_without_receipts() {
        let folder = std::env::temp_dir().join(format!("eth-rattle-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        let folder = folder.to_str().unwrap();
        let transactions = [vec![0x02, 0xc1, 0x01], vec![0x02, 0xc1, 0x02]];
        let header = [0xc1, 0x05];
        let block = chain::encode_block(&header, &transactions, None);
        let receipts = [vec![1, 2, 3], vec![4]];
        let (mut store, records) = Store::open(folder).unwrap();
        assert!(records.is_empty());
        let mut places = Vec::new();
        for receipts in [Some(&receipts[..]), None, Some(&receipts[..])] {
            let added = store.add(&header, Fork::Osaka, &block, &[7; 5], receipts);
            places.push(added.unwrap());
        }
        // The old form has neither the receipts nor the hashes.
        let mut fields = header.to_vec();
        for size in [store.end, block.len() as u64, 0] {
            put_u64(&mut fields, size);
        }
        let mut line = Vec::new();
        put_list(&mut line, &fields);
        store.append(&block, &line).unwrap();
        drop(store);

        let (mut store, records) = Store::open(folder).unwrap();
        assert_eq!(records.len(), 4);
        for (record, (place, hashes)) in records.iter().zip(&places) {
            assert_eq!(hashes.len(), 64);
            assert_eq!(record.hashes.as_ref(), Some(hashes));
            assert_eq!(record.place.has_receipts(), place.has_receipts());
            let stored = store.read(&record.place).unwrap();
            assert_eq!(
                (stored.block, stored.access_list),
                (block.clone(), vec![7; 5])
            );
            let found = store.receipts(&record.place).unwrap();
            assert_eq!(found.is_some(), place.has_receipts());
        }
        assert!(!records[1].place.has_receipts() && !records[3].place.has_receipts());
        assert_eq!(records[3].hashes, None);
        assert_eq!(store.read(&records[3].place).unwrap().block, block);

        store.clear().unwrap();
        store.sync().unwrap();
        drop(store);
        assert!(Store::open(folder).unwrap().1.is_empty());
        std::fs::remove_dir_all(folder).unwrap();
    }
}
