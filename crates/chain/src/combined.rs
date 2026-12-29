// EIP-8288: a block can leave out signatures of its transactions, and comes with one proof
// for all of them. Neither its header nor its transactions have that proof, only its hash.

use aggregate::{Check, LeanVm13, ProofVerifier};
use evm::{Fork, Hash, Signed};
use hashes::keccak256;
use trie::ordered_root;

use crate::ahead::Incoming;
use crate::block::Built;
use crate::error::Error;
use crate::header::Header;
use crate::transaction::{Transaction, leave_out};

/// Consensus selection shared by import and the local builder on Bogota8288.
pub const BLOCK_VERIFIER: LeanVm13 = LeanVm13;

/// How many bytes the proof can have.
pub const MOST_PROOF_SIZE: usize = LeanVm13::MAX_BYTES;
/// How much signed messages it can be about.
const MOST_SIGNED: usize = LeanVm13::MAX_DEPENDENCIES;

/// The hash of no bytes, for a block without such a proof.
pub const NO_BYTES: Hash = [
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0,
    0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
];

/// What is known of the proof for the signatures that a block leaves out.
#[derive(Clone, Copy, Default)]
pub enum CombinedProof<'a> {
    /// Nobody has it. That is no problem if the block leaves out nothing.
    #[default]
    Missing,
    Given(&'a [u8]),
    /// Somebody has checked it before.
    Checked,
}

/// What the signatures say that a transaction lacks.
fn add_left_out(transaction: &Transaction, fork: Fork, all: &mut Vec<Signed>) {
    if let Some(inner) = &transaction.frames {
        for frame in &inner.frames {
            if frame.left_out > 0 {
                all.extend(inner.signed_by(fork, frame));
            }
        }
    }
}

fn sort(all: &mut Vec<Signed>) {
    all.sort();
    all.dedup();
}

/// What the signatures say that these transactions lack, each once and in order. If one of
/// them can't be in any block, this says why.
pub fn left_out(raw: &[impl AsRef<[u8]>], fork: Fork) -> Result<Vec<Signed>, Error> {
    let mut all = Vec::new();
    for (index, bytes) in raw.iter().enumerate() {
        // Others have no frames.
        let bytes = bytes.as_ref();
        if bytes.first() == Some(&6) {
            let transaction = Transaction::decode_in_block(bytes, fork)
                .map_err(|error| Error::Transaction(index, error))?;
            add_left_out(&transaction, fork, &mut all);
        }
    }
    sort(&mut all);
    Ok(all)
}

/// The hash of all that the signatures say which a block leaves out.
pub fn hash_of_signed(all: &[Signed]) -> Hash {
    keccak256(&all.concat())
}

/// Compares what a header says of the signatures that the block leaves out, and starts to
/// check the proof of them if there have to be one. If a transaction can't be read, running
/// the block finds that.
pub(crate) fn check_left_out(
    header: &Header,
    fork: Fork,
    transactions: &Incoming,
    proof: CombinedProof,
) -> Result<Option<Check>, Error> {
    if fork < Fork::Bogota8288 {
        return Ok(None);
    }
    let mut all = Vec::new();
    for index in 0..transactions.len() {
        match transactions.get(index) {
            Ok(transaction) => add_left_out(transaction, fork, &mut all),
            Err(_) => return Ok(None),
        }
    }
    sort(&mut all);
    if all.len() > MOST_SIGNED {
        return Err(Error::TooManyLeftOut);
    }
    if hash_of_signed(&all) != header.left_out_hash {
        return Err(Error::LeftOutHash);
    }
    if let CombinedProof::Given(proof) = proof {
        if proof.len() > MOST_PROOF_SIZE {
            return Err(Error::CombinedProofSize);
        }
        if keccak256(proof) != header.combined_proof_hash {
            return Err(Error::CombinedProofHash);
        }
    }
    // To see this, nobody needs the proof.
    if all.is_empty() != (header.combined_proof_hash == NO_BYTES) {
        return Err(Error::CombinedProof);
    }
    match proof {
        _ if all.is_empty() => Ok(None),
        CombinedProof::Checked => Ok(None),
        CombinedProof::Missing => Err(Error::MissingProof),
        CombinedProof::Given(proof) => {
            Ok(Some(Check::start_with(BLOCK_VERIFIER, proof.to_vec(), all)))
        }
    }
}

impl Built {
    /// The signatures that one proof can be about, with what they say, each once and in
    /// order.
    pub fn signatures(&self) -> Vec<(Signed, Vec<u8>)> {
        self.signatures_and_count().0
    }

    /// Distinct claims for the prover and the number of frames they can shorten.
    /// One explicit message may occur in several transactions.
    pub fn signatures_and_count(&self) -> (Vec<(Signed, Vec<u8>)>, usize) {
        let mut found = Vec::new();
        for raw in &self.transactions {
            if let Ok(Transaction {
                frames: Some(inner),
                ..
            }) = Transaction::decode(raw, self.fork)
            {
                for frame in &inner.frames {
                    let start = evm::claim_size(self.fork, &frame.data);
                    if let (Some(signed), Some(start)) = (inner.signed_by(self.fork, frame), start)
                    {
                        found.push((signed, frame.data[start..].to_vec()));
                    }
                }
            }
        }
        let count = found.len();
        found.sort();
        found.dedup_by(|a, b| a.0 == b.0);
        (found, count)
    }

    /// The same block without the signatures of `all`, which is in order, and with the one
    /// proof that there is for all of them. Nothing if that isn't about just what this block
    /// can leave out then.
    pub fn leave_out(&self, all: &[Signed], proof: &[u8]) -> Option<Built> {
        if self.fork < Fork::Bogota8288 || all.is_empty() || proof.len() > MOST_PROOF_SIZE {
            return None;
        }
        let mut built = self.clone();
        for raw in &mut built.transactions {
            if let Some(shorter) =
                leave_out(raw, self.fork, |signed| all.binary_search(signed).is_ok())
            {
                *raw = shorter;
            }
        }
        if left_out(&built.transactions, self.fork).ok()? != all {
            return None;
        }
        built.combined_proof = proof.to_vec();
        built.header.transactions_root = ordered_root(&built.transactions);
        built.header.combined_proof_hash = keccak256(proof);
        built.header.left_out_hash = hash_of_signed(all);
        built.header.hash = keccak256(&built.header.encode(self.fork));
        Some(built)
    }
}
