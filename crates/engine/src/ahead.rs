// Reading the transactions of a payload before anybody looks at the rest of it. They are most
// of its text, and their root needs all of their bytes too, so several threads share both.

use std::fmt;
use std::sync::Arc;

use json::Json;
use threads::{Team, Work, processors};
use trie::{Leaf, ordered_leaves, root_of_leaves};

/// With less text, waking the threads would cost more than they save.
const LEAST_TEXT: usize = 32 * 1024;
/// About how much text one thread takes at a time.
const PIECE: usize = 24 * 1024;
const MOST_THREADS: usize = 8;

/// The transactions of a payload.
pub struct Transactions {
    pub(crate) raw: Vec<Vec<u8>>,
    pub(crate) root: [u8; 32],
}

/// Threads that read the transactions of payloads, and wait for the next payload between them.
/// Copies share them, and they end with the last copy.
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

/// The bytes of a transaction and its leaf in the trie of them all.
type Read = (usize, Vec<u8>, Leaf);

impl Work for Reading {
    type Own = ();
    /// Nothing if one of them isn't hexadecimal text.
    type Done = Option<Vec<Read>>;

    fn start(&self) {}

    fn piece(&self, _: &mut (), index: usize) -> Option<Vec<Read>> {
        let texts = texts_of(&self.call);
        let mut raw = Vec::new();
        for &index in &self.pieces[index] {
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

/// The transactions in a call of `engine_newPayload`, or none in others.
fn texts_of(call: &Json) -> &[Json] {
    let method = call.get("method").and_then(Json::text).unwrap_or("");
    if !method.starts_with("engine_newPayload") {
        return &[];
    }
    let parameters = call.get("params").map(Json::items).unwrap_or(&[]);
    let payload = parameters.first();
    payload
        .and_then(|payload| payload.get("transactions"))
        .map(Json::items)
        .unwrap_or(&[])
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
    /// Reads the transactions if this is a call with a payload that is worth it. Whatever is
    /// wrong with them is left for `read_payload` to say.
    pub fn read(&self, call: &Arc<Json>) -> Option<Transactions> {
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
        let (most, threads) = (pieces.len(), processors().min(MOST_THREADS));
        let work = Arc::new(Reading {
            call: Arc::clone(call),
            pieces,
        });
        let mut found = Vec::with_capacity(count);
        for piece in self.team.share_out(work, most, threads) {
            found.extend(piece?);
        }
        found.sort_by_key(|(index, _, _)| *index);
        let mut raw = Vec::with_capacity(count);
        let mut leaves = Vec::with_capacity(count);
        for (_, bytes, leaf) in found {
            raw.push(bytes);
            leaves.push(leaf);
        }
        Some(Transactions {
            root: root_of_leaves(&leaves),
            raw,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use trie::ordered_root;

    fn call(method: &str, transactions: Vec<Json>) -> Arc<Json> {
        let payload = vec![(String::from("transactions"), Json::List(transactions))];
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
