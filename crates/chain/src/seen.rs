// Transactions whose signatures have been checked before. Most of those in a block have waited in
// the pool, and to find out again who has signed them would be most of the work with them.

use std::collections::BTreeMap;
use std::sync::Mutex;

use evm::{Address, Fork, Hash};
use hashes::keccak256;

use crate::error::TransactionError;
use crate::transaction::{Authorization, Transaction};

/// What has come of the checks of a transaction.
#[derive(Clone, Debug)]
struct Checked {
    /// By whose rules it was read.
    fork: Fork,
    sender: Address,
    /// Whether the proof of each frame holds, if that was checked.
    proofs: Vec<Option<bool>>,
    /// Whoever finds out who has signed these does so for all.
    authorizations: Vec<Authorization>,
}

/// The checked transactions, by the hash of all their bytes. The hash that names a transaction
/// won't do: one with frames keeps that if somebody changes its proofs.
#[derive(Debug, Default)]
pub struct Seen {
    checked: Mutex<BTreeMap<Hash, Checked>>,
}

impl Seen {
    /// Keeps what the checks of a transaction have found, until `remove`. `whole` is the hash of
    /// the bytes that it was read from, without blobs.
    pub fn add(&self, whole: Hash, fork: Fork, transaction: &Transaction) {
        let mut proofs = Vec::new();
        if let Some(frames) = &transaction.frames {
            for frame in &frames.frames {
                proofs.push(frame.is_proved);
            }
        }
        let checked = Checked {
            fork,
            sender: transaction.sender,
            proofs,
            authorizations: transaction.authorizations.clone(),
        };
        if let Ok(mut all) = self.checked.lock() {
            all.insert(whole, checked);
        }
    }

    pub fn remove(&self, whole: &Hash) {
        if let Ok(mut all) = self.checked.lock() {
            all.remove(whole);
        }
    }

    pub fn len(&self) -> usize {
        self.checked.lock().map_or(0, |all| all.len())
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn find(&self, bytes: &[u8], fork: Fork) -> Option<Checked> {
        // Then there is no need for the hash.
        if self.is_empty() {
            return None;
        }
        let whole = keccak256(bytes);
        let all = self.checked.lock().ok()?;
        let checked = all.get(&whole)?;
        if checked.fork != fork {
            return None;
        }
        Some(checked.clone())
    }

    /// Reads a transaction without its checks, if they were made before.
    pub(crate) fn read(&self, bytes: &[u8], fork: Fork) -> Option<Transaction> {
        let checked = self.find(bytes, fork)?;
        let mut transaction = Transaction::decode_from(bytes, fork, checked.sender).ok()?;
        if let Some(frames) = &mut transaction.frames {
            for (frame, is_proved) in frames.frames.iter_mut().zip(checked.proofs) {
                frame.is_proved = is_proved;
            }
        }
        for (one, copy) in transaction
            .authorizations
            .iter_mut()
            .zip(&checked.authorizations)
        {
            one.share_with(copy);
        }
        Some(transaction)
    }

    /// The same, or else finds out who has signed it, but leaves proofs in frames for later.
    pub(crate) fn read_or_check(
        &self,
        bytes: &[u8],
        fork: Fork,
    ) -> Result<Transaction, TransactionError> {
        match self.read(bytes, fork) {
            Some(transaction) => Ok(transaction),
            None => Transaction::decode(bytes, fork),
        }
    }
}

#[cfg(test)]
mod tests {
    use u256::U256;

    use super::*;

    /// The example of EIP-155, whose sender has the private key 0x4646…46.
    const RAW: &str = "f86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3\
                       a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276\
                       a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83";

    fn raw() -> Vec<u8> {
        let mut out = Vec::new();
        for i in (0..RAW.len()).step_by(2) {
            out.push(u8::from_str_radix(&RAW[i..i + 2], 16).unwrap());
        }
        out
    }

    /// Whoever finds a signer does so for the pool and for all blocks.
    #[test]
    fn signers_are_found_once() {
        let mut waiting = Transaction::decode(&raw(), Fork::Osaka).unwrap();
        waiting.kind = 4;
        let r = U256::from_u64(1);
        waiting.authorizations = vec![Authorization::new(r, [3; 20], 5, 0, r, r)];
        let seen = Seen::default();
        seen.add([1; 32], Fork::Osaka, &waiting);
        let checked = seen.checked.lock().unwrap()[&[1; 32]].clone();
        let mut in_block = Authorization::new(r, [4; 20], 5, 0, r, r);
        assert_ne!(in_block.signer(), None);
        let signer = waiting.authorizations[0].signer();
        in_block.share_with(&checked.authorizations[0]);
        assert_eq!(in_block.signer(), signer);
        // It wasn't found again for the other address.
        assert_ne!(
            in_block.signer(),
            Authorization::new(r, [4; 20], 5, 0, r, r).signer()
        );
    }

    #[test]
    fn checks_only_what_it_has_not_seen() {
        let (raw, fork) = (raw(), Fork::Osaka);
        let whole = keccak256(&raw);
        let checked = Transaction::decode(&raw, fork).unwrap();
        assert_eq!(checked.sender[..4], [0x9d, 0x8a, 0x62, 0xf6]);
        let seen = Seen::default();
        assert!(seen.read(&raw, fork).is_none());

        // With another sender, it shows that nobody looks at the signature again.
        let mut other = checked.clone();
        other.sender = [7; 20];
        seen.add(whole, fork, &other);
        assert_eq!(seen.read(&raw, fork).unwrap().sender, [7; 20]);
        assert_eq!(seen.read_or_check(&raw, fork).unwrap().sender, [7; 20]);

        // It is for these bytes and this fork only.
        assert!(seen.read(&raw, Fork::Prague).is_none());
        for i in 0..raw.len() {
            let mut changed = raw.clone();
            changed[i] ^= 1;
            assert!(seen.read(&changed, fork).is_none());
        }
        seen.remove(&whole);
        assert!(seen.is_empty());
        assert_eq!(
            seen.read_or_check(&raw, fork).unwrap().sender,
            checked.sender
        );
    }
}
