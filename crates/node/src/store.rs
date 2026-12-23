// What a node keeps in its folder:
//
// - `blocks` has each block, its access list, its receipts and then the proof for the
//   signatures that it leaves out, one block after another.
// - `index` has, for each of them in the same order, the header, where the block
//   is, the hashes of its transactions, and a sum of what `blocks` has.
// - `tries` is a folder with the state after a finalized block, and what is left of
//   the states before it. `crates/disk` says how. A restart has to run only the
//   blocks since.
// - `bad` is a folder with the last blocks that weren't valid, for whoever has to find
//   out why. Each has a file with the block, one with its access list, and one with
//   the reason.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};

use chain::{decode_block, transaction_hash};
use engine::Payload;
use evm::Fork;
use hashes::keccak256;
use json::to_hex;
use rlp::{Reader, RlpError, put_bytes, put_list, put_u64};

/// How many blocks `Store::open` checks. The node calls `sync` more often than that.
const CHECKED: usize = 1024;
const SUM_SIZE: usize = 8;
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
    proof_size: usize,
}

impl Place {
    pub fn has_receipts(&self) -> bool {
        self.receipts_size.is_some()
    }

    /// How many bytes there are in all.
    fn size(&self) -> u64 {
        let receipts = self.receipts_size.unwrap_or(0) as u64;
        self.block_size as u64 + self.access_list_size as u64 + receipts + self.proof_size as u64
    }
}

/// A line of the index.
pub struct Record {
    pub header: Vec<u8>,
    pub place: Place,
    /// Where the line starts.
    line: u64,
    /// Of its transactions, one hash after another. Nothing if the client that
    /// wrote this didn't keep them.
    pub hashes: Option<Vec<u8>>,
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
    /// Where its line goes.
    index_end: u64,
    /// Whether something that isn't a whole line may come after that.
    is_torn: bool,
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
    let mut fields = reader.list()?;
    let header = fields.raw()?.to_vec();
    let mut place = Place {
        start: fields.u64()?,
        block_size: fields.u64()? as usize,
        access_list_size: fields.u64()? as usize,
        receipts_size: None,
        proof_size: 0,
    };
    // The size of the receipts, if there are any, the hashes, the sum, and the size of the
    // proof if there is one.
    let mut rest = Vec::new();
    while !fields.is_empty() {
        rest.push(fields.raw()?);
    }
    if let Some(last) = rest.last() {
        // Nothing else has so few bytes, unless it has none.
        let mut last = Reader::new(last);
        let bytes = last.bytes()?;
        if !bytes.is_empty() && bytes.len() < SUM_SIZE {
            for byte in bytes {
                place.proof_size = place.proof_size << 8 | *byte as usize;
            }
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
    let mut hashes = None;
    if let Some(last) = rest.pop() {
        hashes = Some(Reader::new(last).bytes()?.to_vec());
    }
    if let Some(size) = rest.pop() {
        place.receipts_size = Some(Reader::new(size).u64()? as usize);
    }
    if !rest.is_empty() {
        return Err(RlpError::TrailingBytes);
    }
    Ok(Record {
        header,
        place,
        line,
        hashes,
        sum,
    })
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
        size_of_files(&self.folder) + size_of_files(&format!("{}/tries", self.folder))
    }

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
        let mut end = 0u64;
        while !reader.is_empty() {
            let next = match record(&mut reader, good) {
                Ok(next) => next,
                Err(_) => break,
            };
            let sizes = next.place.size();
            if next.place.start != end || end + sizes > size {
                break;
            }
            end += sizes;
            good = (bytes.len() - reader.rest().len()) as u64;
            records.push(next);
        }
        let mut store = Store {
            folder: String::from(folder),
            blocks,
            index,
            end,
            index_end: good,
            is_torn: false,
        };
        store.cut().map_err(fail)?;
        // If the power fails, the computer may have written a line and not yet its block.
        // Those before the last `sync` are safe.
        let mut at = records.len().saturating_sub(CHECKED);
        while at < records.len() {
            if !store.is_whole(&records[at]).map_err(fail)? {
                store.end = records[at].place.start;
                store.index_end = records[at].line;
                store.cut().map_err(fail)?;
                records.truncate(at);
            }
            at += 1;
        }
        Ok((store, records))
    }

    fn is_whole(&mut self, record: &Record) -> std::io::Result<bool> {
        let sum = match &record.sum {
            Some(sum) => sum,
            None => return Ok(true),
        };
        let mut bytes = vec![0; record.place.size() as usize];
        self.blocks.seek(SeekFrom::Start(record.place.start))?;
        self.blocks.read_exact(&mut bytes)?;
        Ok(keccak256(&bytes)[..SUM_SIZE] == sum[..])
    }

    /// Cuts off what comes after the good part of both files.
    fn cut(&mut self) -> std::io::Result<()> {
        self.index.set_len(self.index_end)?;
        self.index.seek(SeekFrom::Start(self.index_end))?;
        self.blocks.set_len(self.end)?;
        self.is_torn = false;
        Ok(())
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
            std::fs::write(format!("{name}.rlp"), &payload.block)?;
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
        write().map_err(|error: std::io::Error| format!("{folder}: {error}"))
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
        self.end = 0;
        self.index_end = 0;
        self.cut()
            .map_err(|error| format!("{}: {error}", self.folder))
    }

    /// The files that `sync` waits for. Somebody can do that without the store.
    pub fn paths(&self) -> [String; 2] {
        [
            format!("{}/blocks", self.folder),
            format!("{}/index", self.folder),
        ]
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
        combined_proof: &[u8],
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
            proof_size: combined_proof.len(),
        };
        let mut fields = header.to_vec();
        put_u64(&mut fields, place.start);
        put_u64(&mut fields, block.len() as u64);
        put_u64(&mut fields, access_list.len() as u64);
        if receipts.is_some() {
            put_u64(&mut fields, encoded.len() as u64);
        }
        put_bytes(&mut fields, &hashes);
        let mut bytes = block.to_vec();
        bytes.extend_from_slice(access_list);
        bytes.extend_from_slice(&encoded);
        bytes.extend_from_slice(combined_proof);
        put_bytes(&mut fields, &keccak256(&bytes)[..SUM_SIZE]);
        if !combined_proof.is_empty() {
            put_u64(&mut fields, combined_proof.len() as u64);
        }
        let mut line = Vec::new();
        put_list(&mut line, &fields);
        self.append(&bytes, &line)
            .map_err(|error| format!("{}: {error}", self.folder))?;
        Ok((place, hashes))
    }

    fn append(&mut self, bytes: &[u8], line: &[u8]) -> std::io::Result<()> {
        // If the disk was full in the middle of a line, nobody could read what comes after.
        if self.is_torn {
            self.cut()?;
        }
        self.is_torn = true;
        self.blocks.seek(SeekFrom::Start(self.end))?;
        self.blocks.write_all(bytes)?;
        self.index.write_all(line)?;
        self.end += bytes.len() as u64;
        self.index_end += line.len() as u64;
        self.is_torn = false;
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

    /// Only the access list of a block. If it has none, this reads nothing.
    pub fn access_list(&mut self, place: &Place) -> Result<Vec<u8>, String> {
        let mut bytes = vec![0; place.access_list_size];
        if !bytes.is_empty() {
            self.blocks
                .seek(SeekFrom::Start(place.start + place.block_size as u64))
                .and_then(|_| self.blocks.read_exact(&mut bytes))
                .map_err(|error| format!("{}: {error}", self.folder))?;
        }
        Ok(bytes)
    }

    /// The proof for the signatures that a block leaves out. If there is none, this reads
    /// nothing.
    pub fn combined_proof(&mut self, place: &Place) -> Result<Vec<u8>, String> {
        let mut bytes = vec![0; place.proof_size];
        if !bytes.is_empty() {
            let start = place.start + place.size() - place.proof_size as u64;
            self.blocks
                .seek(SeekFrom::Start(start))
                .and_then(|_| self.blocks.read_exact(&mut bytes))
                .map_err(|error| format!("{}: {error}", self.folder))?;
        }
        Ok(bytes)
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
        let proofs = [0, 5, 70_000];
        for receipts in [Some(&receipts[..]), None, Some(&receipts[..])] {
            // The proof can be as long as a block's access list or its receipts.
            let proof = vec![9; proofs[places.len()]];
            let added = store.add(&header, Fork::Osaka, &block, &[7; 5], receipts, &proof);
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
        for (index, (record, (place, hashes))) in records.iter().zip(&places).enumerate() {
            let proof = store.combined_proof(&record.place).unwrap();
            assert_eq!(proof, vec![9; proofs[index]]);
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

    /// Adds small blocks, and returns the headers that are there after the files are opened
    /// again.
    fn reopened(folder: &str) -> Vec<u8> {
        let (_, records) = Store::open(folder).unwrap();
        records.iter().map(|record| record.header[1]).collect()
    }

    fn add(store: &mut Store, number: u8) {
        let header = [0xc1, number];
        let block = chain::encode_block(&header, &[vec![0x02, 0xc1, number]], None);
        let receipts = [vec![number; 300]];
        store
            .add(&header, Fork::Osaka, &block, &[7; 5], Some(&receipts), &[])
            .unwrap();
    }

    /// The newest blocks that weren't valid stay, whatever their numbers are, and each is
    /// there once.
    #[test]
    fn keeps_the_newest_bad_blocks() {
        let folder = std::env::temp_dir().join(format!("eth-rattle-bad-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        let folder = folder.to_str().unwrap();
        let (store, _) = Store::open(folder).unwrap();
        let bad = |index: u8| Payload {
            hash: [index; 32],
            parent_hash: [0; 32],
            number: 1000 - index as u64,
            block: vec![index],
            access_list: Vec::new(),
            listed: Vec::new(),
            combined_proof: None,
        };
        let most = MOST_BAD as u8;
        for index in 0..most + 5 {
            store.add_bad(&bad(index), "a reason").unwrap();
            store.add_bad(&bad(index), "a reason").unwrap();
        }
        let (store, _) = Store::open(folder).unwrap();
        let kept = store.bad(1000);
        assert_eq!(kept, (5..most + 5).map(|i| vec![i]).collect::<Vec<_>>());
        assert_eq!(store.bad(2), [[most + 3], [most + 4]]);
        std::fs::remove_dir_all(folder).unwrap();
    }

    /// When a disk is full, the last line may be there only in part. What comes once there
    /// is room has to be there after a restart.
    #[test]
    fn goes_on_after_a_torn_line() {
        let folder = std::env::temp_dir().join(format!("eth-rattle-torn-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        let folder = folder.to_str().unwrap();
        let (mut store, _) = Store::open(folder).unwrap();
        add(&mut store, 1);
        add(&mut store, 2);
        // This is what a full disk leaves.
        store.index.write_all(&[0xf8, 0x99, 0x01]).unwrap();
        store.is_torn = true;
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
        let (mut store, _) = Store::open(folder).unwrap();
        for number in 1..=9 {
            add(&mut store, number);
        }
        // The last byte of block 7, which is one of its receipts.
        let (_, records) = Store::open(folder).unwrap();
        let place = records[7].place;
        store.blocks.seek(SeekFrom::Start(place.start - 1)).unwrap();
        store.blocks.write_all(&[0]).unwrap();
        drop(store);
        assert_eq!(reopened(folder), [1, 2, 3, 4, 5, 6]);

        let (mut store, _) = Store::open(folder).unwrap();
        add(&mut store, 10);
        drop(store);
        assert_eq!(reopened(folder), [1, 2, 3, 4, 5, 6, 10]);
        std::fs::remove_dir_all(folder).unwrap();
    }
}
