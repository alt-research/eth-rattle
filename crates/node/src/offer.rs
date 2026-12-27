// A transaction that somebody offers, read without the node. That takes most of the time,
// since it finds out who has signed it, and the node can do something else meanwhile.

use chain::{Transaction, is_of_all_bytes, payload_hash, transaction_hash};
use evm::{Fork, Hash};
use hashes::keccak256;

use crate::blobs::{Sidecar, split};
use crate::pool::{MOST_BYTES, has_right_signatures};

pub struct Offer {
    /// By whose rules it was read.
    pub(crate) fork: Fork,
    /// Without its blobs.
    pub(crate) raw: Vec<u8>,
    pub(crate) transaction: Transaction,
    pub(crate) blobs: Option<Sidecar>,
    pub(crate) hash: Hash,
    /// What other nodes call it.
    pub(crate) payload_hash: Hash,
    /// The hash of all its bytes.
    pub(crate) whole: Hash,
    pub(crate) has_right_signatures: bool,
    /// Whether it is known who has signed its authorizations.
    pub(crate) has_signers: bool,
}

impl Offer {
    /// What other nodes call it.
    pub fn name(&self) -> &Hash {
        &self.payload_hash
    }

    /// Whether it is one that nobody may send without its blobs, as EIP-4844 has it, but
    /// came without them or with others.
    pub fn lacks_blobs(&self) -> bool {
        match &self.blobs {
            _ if self.transaction.kind != 3 => false,
            Some(blobs) => blobs.hashes() != self.transaction.blob_hashes,
            None => true,
        }
    }

    /// Finds out who has signed its authorizations. There can be more than a thousand, so
    /// this is only for those that the pool would take.
    pub fn find_signers(&mut self) {
        for one in &self.transaction.authorizations {
            one.signer();
        }
        self.has_signers = true;
    }

    /// Reads a transaction by the rules of the head's fork.
    pub fn read(raw: &[u8], fork: Fork) -> Result<Offer, String> {
        let (raw, blobs) = split(raw).map_err(|error| format!("not a transaction: {error:?}"))?;
        if raw.len() > MOST_BYTES {
            return Err(String::from("the transaction is too long"));
        }
        let mut transaction = Transaction::decode(&raw, fork)
            .map_err(|error| format!("not a transaction: {error:?}"))?;
        let payload_hash = payload_hash(&raw, fork);
        let whole = if is_of_all_bytes(&raw, fork) {
            payload_hash
        } else {
            keccak256(&raw)
        };
        Ok(Offer {
            fork,
            hash: transaction_hash(&raw, fork),
            payload_hash,
            whole,
            has_right_signatures: has_right_signatures(&mut transaction, fork),
            has_signers: transaction.authorizations.is_empty(),
            raw,
            transaction,
            blobs,
        })
    }
}
