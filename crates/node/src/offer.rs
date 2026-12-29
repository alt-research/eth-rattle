// A transaction that somebody offers, read without the node. That takes most of the time,
// since it finds out who has signed it, and the node can do something else meanwhile.

use std::collections::BTreeSet;

use chain::{Transaction, is_of_all_bytes, payload_hash, transaction_hash};
use evm::{Fork, Hash};
use hashes::keccak256;

use crate::blobs::{Sidecar, split};
use crate::pool::{MOST_BYTES, has_right_signatures};

// Local EIP-8288 admission policy, independent of wallet nonce queue depth.
const MAX_SIGS_PER_TX: usize = 16;

/// Only provable faults under shared fork rules justify disconnection.
#[derive(Debug)]
pub enum Rejection {
    InvalidFrame(String),
    Other(String),
}

pub struct Offer {
    pub(crate) from_peer: bool,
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
        Self::decode(raw, fork, false).map_err(|e| match e {
            Rejection::InvalidFrame(s) | Rejection::Other(s) => s,
        })
    }

    /// Peer input never acquires the local builder's admission privileges.
    pub fn from_peer(raw: &[u8], fork: Fork) -> Result<Offer, Rejection> {
        Self::decode(raw, fork, true)
    }

    fn decode(raw: &[u8], fork: Fork, from_peer: bool) -> Result<Offer, Rejection> {
        let invalid = |message: String| {
            if raw.first() == Some(&6) && fork >= Fork::Bogota1 {
                Rejection::InvalidFrame(message)
            } else {
                Rejection::Other(message)
            }
        };
        let (raw, blobs) =
            split(raw).map_err(|error| invalid(format!("not a transaction: {error:?}")))?;
        if raw.len() > MOST_BYTES {
            return Err(Rejection::Other("the transaction is too long".into()));
        }
        let mut transaction = Transaction::decode(&raw, fork)
            .map_err(|error| invalid(format!("not a transaction: {error:?}")))?;
        if from_peer
            && transaction.frames.is_some()
            && chain::most_frame_gas(fork, &transaction).is_none()
        {
            return Err(invalid("invalid frame constraints".into()));
        }
        if fork >= Fork::Bogota8288 {
            if let Some(tx) = &transaction.frames {
                if tx.frames.len() > MAX_SIGS_PER_TX {
                    let mut distinct = BTreeSet::new();
                    for frame in &tx.frames {
                        if let Some(pair) = tx.signed_by(fork, frame) {
                            distinct.insert(pair);
                            if distinct.len() > MAX_SIGS_PER_TX {
                                return Err(Rejection::Other(
                                    "too many distinct signature dependencies".into(),
                                ));
                            }
                        }
                    }
                }
            }
        }
        if from_peer
            && transaction
                .frames
                .as_ref()
                .is_some_and(|tx| !crate::pool::public_prefix(tx))
        {
            return Err(Rejection::Other("private frame prefix".into()));
        }
        let payload_hash = payload_hash(&raw, fork);
        let whole = if is_of_all_bytes(&raw, fork) {
            payload_hash
        } else {
            keccak256(&raw)
        };
        let has_right_signatures = has_right_signatures(&mut transaction, fork);
        if from_peer && !has_right_signatures {
            return Err(invalid("invalid protocol proof".into()));
        }
        Ok(Offer {
            from_peer,
            fork,
            hash: transaction_hash(&raw, fork),
            payload_hash,
            whole,
            has_right_signatures,
            has_signers: transaction.authorizations.is_empty(),
            raw,
            transaction,
            blobs,
        })
    }
}
