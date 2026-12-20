// The blobs of transactions. Blocks only have their hashes, so a node keeps the
// blobs themselves apart, for the transactions that wait and for a while also for
// those that blocks have taken.

use std::collections::BTreeMap;

use curves::{BLOB_SIZE, CELLS, verify_blobs, verify_blobs_by_cells};
use evm::{Fork, Hash};
use hashes::sha256;
use rlp::{Reader, RlpError, put_bytes, put_list, put_u64};

const POINT_SIZE: usize = 48;
/// How many transactions can have their blobs here, and how many bytes.
const MOST_KEPT: usize = 1024;
const MOST_BYTES: usize = 512 << 20;

/// The blobs of a transaction, or of all those in a block.
#[derive(Clone, Default)]
pub struct Sidecar {
    pub blobs: Vec<Vec<u8>>,
    /// One for each blob.
    pub commitments: Vec<Vec<u8>>,
    /// One for each blob, or for each of its cells.
    pub proofs: Vec<Vec<u8>>,
}

/// Whether blobs have a proof for each cell, as EIP-7594 wants it since Osaka.
pub fn wants_cells(fork: Fork) -> bool {
    fork >= Fork::Osaka
}

/// Splits what users send into the transaction as blocks have it and its blobs, if
/// they are there.
pub fn split(raw: &[u8]) -> Result<(Vec<u8>, Option<Sidecar>), RlpError> {
    if raw.is_empty() || raw[0] != 3 && raw[0] != 6 {
        return Ok((raw.to_vec(), None));
    }
    let mut fields = Reader::of_list(&raw[1..])?;
    if !fields.next_is_list() {
        return Ok((raw.to_vec(), None));
    }
    let mut transaction = vec![raw[0]];
    transaction.extend_from_slice(fields.raw()?);
    // Blobs with proofs of cells come after the number of this form.
    let has_cells = !fields.next_is_list();
    if has_cells && fields.u64()? != 1 {
        return Err(RlpError::WrongKind);
    }
    let sidecar = Sidecar {
        blobs: read_items(fields.list()?, BLOB_SIZE)?,
        commitments: read_items(fields.list()?, POINT_SIZE)?,
        proofs: read_items(fields.list()?, POINT_SIZE)?,
    };
    fields.finish()?;
    let count = if has_cells { CELLS } else { 1 };
    if sidecar.commitments.len() != sidecar.blobs.len()
        || sidecar.proofs.len() != count * sidecar.blobs.len()
    {
        return Err(RlpError::WrongLength);
    }
    Ok((transaction, Some(sidecar)))
}

/// The same together again, which is how nodes send it to each other. The first
/// part has to be a transaction with a type.
pub fn join(raw: &[u8], blobs: &Sidecar) -> Vec<u8> {
    let mut fields = raw[1..].to_vec();
    if blobs.has_cells() {
        put_u64(&mut fields, 1);
    }
    for items in [&blobs.blobs, &blobs.commitments, &blobs.proofs] {
        let mut list = Vec::new();
        for item in items {
            put_bytes(&mut list, item);
        }
        put_list(&mut fields, &list);
    }
    let mut out = vec![raw[0]];
    put_list(&mut out, &fields);
    out
}

/// Whether the proofs that come with a transaction are right. This takes long and
/// needs no node.
pub fn has_right_proofs(raw: &[u8]) -> bool {
    match split(raw) {
        Ok((_, Some(blobs))) => blobs.has_right_proofs(),
        Ok((_, None)) => true,
        Err(_) => false,
    }
}

fn read_items(mut list: Reader, size: usize) -> Result<Vec<Vec<u8>>, RlpError> {
    let mut out = Vec::new();
    while !list.is_empty() {
        let item = list.bytes()?;
        if item.len() != size {
            return Err(RlpError::WrongLength);
        }
        out.push(item.to_vec());
    }
    Ok(out)
}

impl Sidecar {
    /// Whether there is a proof for each cell.
    pub fn has_cells(&self) -> bool {
        self.proofs.len() > self.blobs.len()
    }

    /// The hashes by which transactions name the blobs.
    pub fn hashes(&self) -> Vec<Hash> {
        let mut out = Vec::with_capacity(self.commitments.len());
        for commitment in &self.commitments {
            let mut hash = sha256(commitment);
            hash[0] = 1;
            out.push(hash);
        }
        out
    }

    /// Whether these are the blobs of the commitments. This takes about 50
    /// milliseconds for each blob, if the proofs are those of cells.
    fn has_right_proofs(&self) -> bool {
        let result = if self.has_cells() {
            verify_blobs_by_cells(&self.blobs, &self.commitments, &self.proofs)
        } else {
            verify_blobs(&self.blobs, &self.commitments, &self.proofs)
        };
        result == Ok(true)
    }

    fn size(&self) -> usize {
        self.blobs.len() * BLOB_SIZE + (self.commitments.len() + self.proofs.len()) * POINT_SIZE
    }

    /// The proofs of one of the blobs.
    pub fn proofs_of(&self, index: usize) -> &[Vec<u8>] {
        let count = self.proofs.len() / self.blobs.len();
        &self.proofs[index * count..(index + 1) * count]
    }
}

struct Kept {
    sidecar: Sidecar,
    /// The number of the block after which its transaction didn't wait any more.
    since: Option<u64>,
}

/// How many sidecars would wait, and how large they would be.
pub struct Room {
    count: usize,
    size: usize,
}

impl Room {
    pub fn is_enough(&self) -> bool {
        self.count <= MOST_KEPT && self.size <= MOST_BYTES
    }

    /// Makes more by taking away one that waits.
    pub fn add(&mut self, sidecar: &Sidecar) {
        self.count -= 1;
        self.size -= sidecar.size();
    }
}

/// The blobs of many transactions.
#[derive(Default)]
pub struct Blobs {
    /// By the transaction's hash.
    kept: BTreeMap<Hash, Kept>,
    /// The place of a blob in its transaction, by the hashes of both.
    places: BTreeMap<(Hash, Hash), usize>,
    size: usize,
}

impl Blobs {
    pub fn is_empty(&self) -> bool {
        self.kept.is_empty()
    }

    /// The blobs of a transaction.
    pub fn of(&self, transaction: &Hash) -> Option<&Sidecar> {
        Some(&self.kept.get(transaction)?.sidecar)
    }

    /// A blob by its hash, as its place in a sidecar with the wanted kind of
    /// proofs.
    pub fn find(&self, blob: &Hash, with_cells: bool) -> Option<(&Sidecar, usize)> {
        let range = (*blob, [0; 32])..=(*blob, [0xff; 32]);
        for ((_, transaction), index) in self.places.range(range) {
            if let Some(sidecar) = self.of(transaction) {
                if sidecar.has_cells() == with_cells {
                    return Some((sidecar, *index));
                }
            }
        }
        None
    }

    /// How much there would be with these blobs, next to those of transactions that wait.
    pub fn room(&self, sidecar: &Sidecar) -> Room {
        let mut room = Room {
            count: 1,
            size: sidecar.size(),
        };
        for kept in self.kept.values() {
            if kept.since.is_none() {
                room.count += 1;
                room.size += kept.sidecar.size();
            }
        }
        room
    }

    /// Keeps the blobs of a transaction that waits. If they need the room, the
    /// oldest of those that don't wait go.
    pub fn add(&mut self, transaction: Hash, sidecar: Sidecar) {
        self.remove(&transaction);
        while self.kept.len() >= MOST_KEPT || self.size + sidecar.size() > MOST_BYTES {
            match self.oldest() {
                Some(oldest) => self.remove(&oldest),
                None => break,
            }
        }
        for (index, blob) in sidecar.hashes().into_iter().enumerate() {
            self.places.insert((blob, transaction), index);
        }
        self.size += sidecar.size();
        let kept = Kept {
            sidecar,
            since: None,
        };
        self.kept.insert(transaction, kept);
    }

    /// Of the transactions that don't wait any more, the one that has waited last
    /// the longest time ago.
    fn oldest(&self) -> Option<Hash> {
        let mut found: Option<(u64, Hash)> = None;
        for (transaction, kept) in &self.kept {
            match (kept.since, found) {
                (None, _) => (),
                (Some(since), Some((least, _))) if since >= least => (),
                (Some(since), _) => found = Some((since, *transaction)),
            }
        }
        Some(found?.1)
    }

    pub fn remove(&mut self, transaction: &Hash) {
        if let Some(kept) = self.kept.remove(transaction) {
            self.size -= kept.sidecar.size();
            for blob in kept.sidecar.hashes() {
                self.places.remove(&(blob, *transaction));
            }
        }
    }

    /// Notes whether a transaction waits, and if not, since which block.
    pub fn mark(&mut self, transaction: &Hash, since: Option<u64>) {
        if let Some(kept) = self.kept.get_mut(transaction) {
            kept.since = since;
        }
    }

    /// Drops the blobs of transactions that haven't waited since before a block.
    pub fn forget(&mut self, number: u64) {
        while let Some(oldest) = self.oldest() {
            match self.kept.get(&oldest) {
                Some(kept) if kept.since < Some(number) => self.remove(&oldest),
                _ => break,
            }
        }
    }
}
