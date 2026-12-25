// Reading the transactions and the access list of a payload before anybody looks at the rest of
// it. They are most of its text, and their root and its hash need all of their bytes too, so
// several threads share that.

use std::fmt;
use std::sync::Arc;

use evm::Accesses;
use hashes::keccak256;
use json::Json;
use threads::{Team, Work, processors};
use trie::{Leaf, ordered_leaves, root_of_leaves};

/// With less text, waking the threads would cost more than they save.
const LEAST_TEXT: usize = 32 * 1024;
/// About how much text one thread takes at a time.
const PIECE: usize = 24 * 1024;
const MOST_THREADS: usize = 8;

/// What has been read of a payload.
pub struct Ahead {
    /// The transactions, and their root.
    pub(crate) raw: Vec<Vec<u8>>,
    pub(crate) root: [u8; 32],
    pub(crate) list: Option<List>,
}

/// An access list.
pub(crate) struct List {
    pub bytes: Vec<u8>,
    pub hash: [u8; 32],
    /// Nothing if it isn't one.
    pub decoded: Option<Arc<Accesses>>,
}

/// Threads that read much of a payload, and wait for the next payload between them. Copies
/// share them, and they end with the last copy.
#[derive(Clone, Default)]
pub struct Readers {
    team: Arc<Team<Reading>>,
}

impl fmt::Debug for Readers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Readers")
    }
}

/// A call with a payload, and which of its transactions are read together.
struct Reading {
    call: Arc<Json>,
    pieces: Vec<Vec<usize>>,
}

enum Read {
    /// The bytes of transactions, and their leaves in the trie of them all.
    Transactions(Vec<(usize, Vec<u8>, Leaf)>),
    List(List),
    /// Something isn't hexadecimal text, or there is no list.
    Nothing,
}

impl Work for Reading {
    type Own = ();
    type Done = Read;

    fn start(&self) {}

    /// The first piece is the access list, since that takes longest.
    fn piece(&self, _: &mut (), index: usize) -> Read {
        let read = match index.checked_sub(1) {
            Some(index) => self.transactions(index).map(Read::Transactions),
            None => self.list().map(Read::List),
        };
        read.unwrap_or(Read::Nothing)
    }
}

impl Reading {
    fn list(&self) -> Option<List> {
        let bytes = payload_of(&self.call)?.get("blockAccessList")?.bytes()?;
        Some(List {
            hash: keccak256(&bytes),
            decoded: Accesses::decode(&bytes).ok().map(Arc::new),
            bytes,
        })
    }

    fn transactions(&self, piece: usize) -> Option<Vec<(usize, Vec<u8>, Leaf)>> {
        let texts = texts_of(&self.call);
        let mut raw = Vec::new();
        for &index in &self.pieces[piece] {
            raw.push((index, texts[index].bytes()?));
        }
        let mut values = Vec::with_capacity(raw.len());
        for (index, bytes) in &raw {
            values.push((*index, bytes.as_slice()));
        }
        let leaves = ordered_leaves(texts.len(), &values);
        let mut out = Vec::with_capacity(raw.len());
        for ((index, bytes), leaf) in raw.into_iter().zip(leaves) {
            out.push((index, bytes, leaf));
        }
        Some(out)
    }
}

/// The payload in a call of `engine_newPayload`, or nothing in others.
fn payload_of(call: &Json) -> Option<&Json> {
    let method = call.get("method")?.text()?;
    if !method.starts_with("engine_newPayload") {
        return None;
    }
    call.get("params")?.items().first()
}

fn texts_of(call: &Json) -> &[Json] {
    let texts = payload_of(call).and_then(|payload| payload.get("transactions"));
    texts.map(Json::items).unwrap_or(&[])
}

/// Which transactions to read together. The longest come first, since others can wait for the
/// end of one, and those of about the same length are together, since they are hashed so.
fn pieces_of(texts: &[Json]) -> Vec<Vec<usize>> {
    let length = |index: usize| texts[index].text().map_or(0, str::len);
    let mut order: Vec<usize> = (0..texts.len()).collect();
    order.sort_by_key(|&index| std::cmp::Reverse(length(index)));
    let mut pieces = Vec::new();
    let mut piece = Vec::new();
    let mut size = 0;
    for index in order {
        piece.push(index);
        size += length(index);
        if piece.len() % 4 == 0 && size >= PIECE {
            pieces.push(std::mem::take(&mut piece));
            size = 0;
        }
    }
    if !piece.is_empty() {
        pieces.push(piece);
    }
    pieces
}

impl Readers {
    /// Reads what it can if this is a call with a payload that is worth it. Whatever is wrong
    /// with that is left for `read_payload` to say.
    pub fn read(&self, call: &Arc<Json>) -> Option<Ahead> {
        let texts = texts_of(call);
        let mut size = 0;
        for text in texts {
            size += text.text()?.len();
        }
        if size < LEAST_TEXT {
            return None;
        }
        let count = texts.len();
        let pieces = pieces_of(texts);
        let (most, threads) = (pieces.len() + 1, processors().min(MOST_THREADS));
        let work = Arc::new(Reading {
            call: Arc::clone(call),
            pieces,
        });
        let mut found = Vec::with_capacity(count);
        let mut list = None;
        for read in self.team.share_out(work, most, threads) {
            match read {
                Read::Transactions(some) => found.extend(some),
                Read::List(whole) => list = Some(whole),
                Read::Nothing => (),
            }
        }
        if found.len() != count {
            return None;
        }
        found.sort_by_key(|(index, _, _)| *index);
        let mut raw = Vec::with_capacity(count);
        let mut leaves = Vec::with_capacity(count);
        for (_, bytes, leaf) in found {
            raw.push(bytes);
            leaves.push(leaf);
        }
        Some(Ahead {
            root: root_of_leaves(&leaves),
            raw,
            list,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use trie::ordered_root;

    const LIST: [u8; 3] = [0xc2, 0x01, 0x02];

    fn call(method: &str, transactions: Vec<Json>) -> Arc<Json> {
        let list = Json::Text(json::to_hex(&LIST));
        let payload = vec![
            (String::from("transactions"), Json::List(transactions)),
            (String::from("blockAccessList"), list),
        ];
        Arc::new(Json::Object(vec![
            (String::from("method"), Json::Text(String::from(method))),
            (
                String::from("params"),
                Json::List(vec![Json::Object(payload)]),
            ),
        ]))
    }

    #[test]
    fn reads_them_all_in_their_order() {
        let readers = Readers::default();
        for count in [1, 2, 7, 43, 130, 700] {
            let mut raw = Vec::new();
            let mut texts = Vec::new();
            for i in 0..count {
                let size = [20_000 / count, 110, 5880][i % 3] + i % 5;
                raw.push(vec![(i * 31) as u8; size]);
                texts.push(Json::Text(json::to_hex(&raw[i])));
            }
            let size: usize = raw.iter().map(|raw| 2 * raw.len() + 2).sum();
            let found = readers.read(&call("engine_newPayloadV5", texts.clone()));
            assert_eq!(found.is_some(), size >= LEAST_TEXT);
            if let Some(found) = found {
                assert_eq!(found.root, ordered_root(&raw));
                assert_eq!(found.raw, raw);
                let list = found.list.unwrap();
                assert_eq!((list.bytes, list.hash), (LIST.to_vec(), keccak256(&LIST)));
                // It isn't an access list, but that is for others to say.
                assert!(list.decoded.is_none());
            }
            assert!(readers.read(&call("eth_call", texts.clone())).is_none());
            // Nothing comes of those with something wrong.
            for wrong in [Json::Null, Json::Text(String::from("0x0g"))] {
                texts[count / 2] = wrong;
                assert!(
                    readers
                        .read(&call("engine_newPayloadV5", texts.clone()))
                        .is_none()
                );
            }
        }
    }
}
