// States that go to other nodes, in parts.

use evm::{EMPTY_CODE_HASH, Hash, parts_of};
use rlp::{Reader, RlpError, put_bytes, put_list, put_u64, put_u256};
use trie::{EMPTY_ROOT, Nodes};

use crate::node::{KEPT_STATES, Node};

/// The fields of an encoded account, where a root or a code hash can be left out.
fn rewrite(account: &[u8], is_slim: bool) -> Result<Vec<u8>, RlpError> {
    let mut reader = Reader::of_list(account)?;
    let mut fields = Vec::new();
    put_u64(&mut fields, reader.u64()?);
    put_u256(&mut fields, &reader.u256()?);
    for default in [EMPTY_ROOT, EMPTY_CODE_HASH] {
        let bytes = reader.bytes()?;
        let hash: Hash = if bytes.is_empty() {
            default
        } else {
            bytes.try_into().map_err(|_| RlpError::WrongLength)?
        };
        if is_slim && hash == default {
            put_bytes(&mut fields, &[]);
        } else {
            put_bytes(&mut fields, &hash);
        }
    }
    reader.finish()?;
    let mut out = Vec::new();
    put_list(&mut out, &fields);
    Ok(out)
}

/// An account as nodes send it to each other, which leaves out what most don't have.
pub fn slim(account: &[u8]) -> Result<Vec<u8>, RlpError> {
    rewrite(account, true)
}

/// The same account as it is in the trie.
pub fn whole(account: &[u8]) -> Result<Vec<u8>, RlpError> {
    rewrite(account, false)
}

impl Node {
    /// Whether this is the root of the state after one of the last blocks, and it is here.
    pub fn has_root(&self, root: &Hash) -> bool {
        let mut number = self.head_header().number;
        let mut left = KEPT_STATES;
        while let Some(known) = self.at_number(number).and_then(|hash| self.block(&hash)) {
            if !known.has_state {
                return false;
            }
            if known.header.state_root == *root {
                return true;
            }
            if number == 0 || left == 0 {
                return false;
            }
            number -= 1;
            left -= 1;
        }
        false
    }

    /// The nodes of all states that are here.
    pub fn nodes(&mut self) -> &mut Nodes {
        self.runner.state.nodes()
    }

    /// The storage root of the account with this hash, in the state with this root.
    pub fn storage_root(&mut self, root: &Hash, account: &Hash) -> Option<Hash> {
        let account = self.nodes().get(root, account).ok()??;
        Some(parts_of(&account).ok()?.0)
    }

    pub fn find_code(&self, hash: &Hash) -> Option<Vec<u8>> {
        self.runner.state.find_code(hash)
    }
}
