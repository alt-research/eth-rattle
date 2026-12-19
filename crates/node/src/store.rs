// What a node keeps in its folder:
//
// - `blocks` has each block, its access list and then its receipts, one block
//   after another.
// - `index` has, for each of them in the same order, the header, where the block
//   is, and the hashes of its transactions.
// - `state` has the whole state after one block. It is replaced now and then,
//   so that a restart has to run only the blocks since.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};

use chain::{decode_block, transaction_hash};
use evm::Hash;
use rlp::{Reader, RlpError, put_bytes, put_list, put_u64};

/// Where a block is in the file.
#[derive(Clone, Copy, Debug)]
pub struct Place {
    start: u64,
    block_size: usize,
    access_list_size: usize,
    /// Nothing for a block that an older version has written, which didn't keep
    /// the receipts.
    receipts_size: Option<usize>,
}

impl Place {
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
    /// Of its transactions, one hash after another.
    pub hashes: Vec<u8>,
}

/// A block as the file has it.
pub struct Stored {
    pub block: Vec<u8>,
    /// Empty before Amsterdam.
    pub access_list: Vec<u8>,
}

/// The hashes of a block's transactions, one after another.
fn hashes_of(block: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if let Ok(body) = decode_block(block) {
        for raw in &body.transactions {
            out.extend_from_slice(&transaction_hash(raw));
        }
    }
    out
}

/// The state after a block.
pub struct Saved {
    pub block: Hash,
    pub nodes: Vec<Vec<u8>>,
    pub codes: Vec<Vec<u8>>,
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
    let mut hashes = Vec::new();
    if !fields.is_empty() {
        place.receipts_size = Some(fields.u64()? as usize);
        hashes = fields.bytes()?.to_vec();
    }
    fields.finish()?;
    Ok(Record {
        header,
        place,
        hashes,
    })
}

fn saved(bytes: &[u8]) -> Result<Saved, RlpError> {
    let mut reader = Reader::new(bytes);
    let block = reader.hash()?;
    let mut count = reader.u64()?;
    let mut nodes = Vec::new();
    while count > 0 {
        nodes.push(reader.bytes()?.to_vec());
        count -= 1;
    }
    let mut codes = Vec::new();
    while !reader.is_empty() {
        codes.push(reader.bytes()?.to_vec());
    }
    Ok(Saved {
        block,
        nodes,
        codes,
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
        for record in &mut records {
            if record.place.receipts_size.is_none() && record.place.block_size > 0 {
                record.hashes = hashes_of(&store.read(&record.place)?.block);
            }
        }
        Ok((store, records))
    }

    /// Cuts off what comes after the good part of both files.
    fn cut(&mut self, index_size: u64) -> std::io::Result<()> {
        self.index.set_len(index_size)?;
        self.index.seek(SeekFrom::Start(index_size))?;
        self.blocks.set_len(self.end)?;
        Ok(())
    }

    pub fn add(
        &mut self,
        header: &[u8],
        block: &[u8],
        access_list: &[u8],
        receipts: &[Vec<u8>],
    ) -> Result<(Place, Vec<u8>), String> {
        let hashes = hashes_of(block);
        let mut encoded = Vec::new();
        for receipt in receipts {
            put_bytes(&mut encoded, receipt);
        }
        let place = Place {
            start: self.end,
            block_size: block.len(),
            access_list_size: access_list.len(),
            receipts_size: Some(encoded.len()),
        };
        let mut fields = header.to_vec();
        put_u64(&mut fields, place.start);
        put_u64(&mut fields, block.len() as u64);
        put_u64(&mut fields, access_list.len() as u64);
        put_u64(&mut fields, encoded.len() as u64);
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

    /// Replaces the saved state. A crash at any moment leaves the old one or the
    /// new one.
    pub fn save(&self, state: &Saved) -> Result<(), String> {
        let mut bytes = Vec::new();
        put_bytes(&mut bytes, &state.block);
        put_u64(&mut bytes, state.nodes.len() as u64);
        for node in &state.nodes {
            put_bytes(&mut bytes, node);
        }
        for code in &state.codes {
            put_bytes(&mut bytes, code);
        }
        let path = format!("{}/state", self.folder);
        let fresh = format!("{path}.new");
        write_whole(&fresh, &bytes).map_err(|error| format!("{fresh}: {error}"))?;
        std::fs::rename(&fresh, &path).map_err(|error| format!("{path}: {error}"))
    }

    /// The saved state, if there is one.
    pub fn saved(&self) -> Result<Option<Saved>, String> {
        let path = format!("{}/state", self.folder);
        if !std::fs::exists(&path).map_err(|error| format!("{path}: {error}"))? {
            return Ok(None);
        }
        let bytes = std::fs::read(&path).map_err(|error| format!("{path}: {error}"))?;
        match saved(&bytes) {
            Ok(state) => Ok(Some(state)),
            Err(_) => Err(format!("{path}: this file is damaged, and has to go")),
        }
    }
}

fn write_whole(path: &str, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = File::create(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}
