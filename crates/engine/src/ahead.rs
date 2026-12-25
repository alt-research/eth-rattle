// Reading the transactions and the access list of a payload before anybody looks at the rest of
// it. They are most of its text, and their root and its hash need all of their bytes too, so
// several threads share that. Then they find out who has signed the transactions, while others
// go on with the block.

use std::fmt;
use std::sync::Arc;

use chain::{Config, Incoming, Seen};
use evm::{Accesses, Hash};
use hashes::keccak256;
use json::Json;
use threads::{Begun, Crew, Work, processors};
use trie::{Leaf, ordered_leaves, root_of_leaves};

use crate::{hash, small};

/// With less text, waking the threads would cost more than they save.
const LEAST_TEXT: usize = 32 * 1024;
/// About how much text one thread takes at a time.
const PIECE: usize = 24 * 1024;
const MOST_THREADS: usize = 16;
/// With so many transactions, it is worth it because of their signatures.
const ENOUGH: usize = 8;

/// What has been read of a payload.
pub struct Ahead {
    /// The transactions, and their root. All of their bytes are there.
    pub(crate) transactions: Arc<Incoming>,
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

/// Threads that read much of a payload. Copies share them.
#[derive(Clone, Default)]
pub struct Readers {
    crew: Arc<Crew>,
    seen: Arc<Seen>,
}

impl fmt::Debug for Readers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Readers")
    }
}

/// A call with a payload.
struct Reading {
    call: Arc<Json>,
    transactions: Arc<Incoming>,
    /// Which of them are read together.
    pieces: Vec<Vec<usize>>,
    /// In which order to look at their signatures.
    order: Vec<usize>,
}

enum Read {
    /// The leaves of transactions in the trie of them all.
    Transactions(Vec<(usize, Leaf)>),
    List(List),
    /// Something isn't hexadecimal text, or there is no list. Or nobody waits for this.
    Nothing,
}

impl Work for Reading {
    type Own = ();
    type Done = Read;

    fn start(&self) {}

    /// The first piece is the access list, since that takes longest. The signatures come last,
    /// one by one.
    fn piece(&self, _: &mut (), index: usize) -> Read {
        let Some(index) = index.checked_sub(1) else {
            return self.list().map_or(Read::Nothing, Read::List);
        };
        let Some(index) = index.checked_sub(self.pieces.len()) else {
            return self.leaves(index).map_or(Read::Nothing, Read::Transactions);
        };
        let index = self.order[index];
        if self.bytes(index).is_some() {
            self.transactions.prepare(index);
        }
        Read::Nothing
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

    /// The bytes of a transaction, which one of the threads gets out of the text.
    fn bytes(&self, index: usize) -> Option<&[u8]> {
        self.transactions
            .bytes(index, || texts_of(&self.call).get(index)?.bytes())
    }

    fn leaves(&self, piece: usize) -> Option<Vec<(usize, Leaf)>> {
        let mut values = Vec::new();
        for &index in &self.pieces[piece] {
            values.push((index, self.bytes(index)?));
        }
        let leaves = ordered_leaves(self.order.len(), &values);
        let mut out = Vec::with_capacity(values.len());
        for ((index, _), leaf) in values.into_iter().zip(leaves) {
            out.push((index, leaf));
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

fn length(text: &Json) -> usize {
    text.text().map_or(0, str::len)
}

/// The longest transactions come first, since others can wait for the end of one. They also have
/// the signatures that take longest.
fn order_of(texts: &[Json]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..texts.len()).collect();
    order.sort_by_key(|&index| std::cmp::Reverse(length(&texts[index])));
    order
}

/// Which transactions to read together. Those of about the same length are, since they are
/// hashed so.
fn pieces_of(texts: &[Json], order: &[usize]) -> Vec<Vec<usize>> {
    let mut pieces = Vec::new();
    let mut piece = Vec::new();
    let mut size = 0;
    for &index in order {
        piece.push(index);
        size += length(&texts[index]);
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
    /// The signatures of transactions in `seen` aren't checked again.
    pub fn new(crew: Arc<Crew>, seen: Arc<Seen>) -> Readers {
        Readers { crew, seen }
    }

    /// Begins to read what it can if this is a call with a payload that is worth it. Whatever is
    /// wrong with that is left for `read_payload` to say.
    pub fn read(&self, config: &Config, call: &Arc<Json>) -> Option<Underway> {
        let texts = texts_of(call);
        let size: usize = texts.iter().map(length).sum();
        if size < LEAST_TEXT && texts.len() < ENOUGH {
            return None;
        }
        self.read_any(config, call)
    }

    /// The same for each call with a payload.
    pub fn read_any(&self, config: &Config, call: &Arc<Json>) -> Option<Underway> {
        let texts = texts_of(call);
        let payload = payload_of(call)?;
        let fork = config.rules_at(small(payload, "timestamp").ok()?)?.fork;
        let most_gas = small(payload, "gasLimit").ok()?;
        let order = order_of(texts);
        let reading = Arc::new(Reading {
            call: Arc::clone(call),
            transactions: Arc::new(Incoming::expect(texts.len(), fork, most_gas, &self.seen)),
            pieces: pieces_of(texts, &order),
            order,
        });
        let count = 1 + reading.pieces.len() + reading.order.len();
        let threads = processors().min(MOST_THREADS + 1) - 1;
        let begun = self.crew.begin(Arc::clone(&reading), count, threads);
        let mut list = None;
        begun.each(0..1, false, |_, read| {
            if let Read::List(whole) = read {
                list = Some(whole);
            }
            false
        });
        Some(Underway {
            reading,
            begun,
            list,
        })
    }
}

/// A payload of which only the access list has been read, while threads read the rest.
pub struct Underway {
    reading: Arc<Reading>,
    begun: Begun<Reading>,
    list: Option<List>,
}

impl Underway {
    /// The access list, if there is one.
    pub fn list(&self) -> Option<&Arc<Accesses>> {
        self.list.as_ref()?.decoded.as_ref()
    }

    /// What the payload says is its block's hash. Nobody has looked whether that is so.
    pub fn hash(&self) -> Option<Hash> {
        hash(payload_of(&self.reading.call)?, "blockHash").ok()
    }

    pub fn parent_hash(&self) -> Option<Hash> {
        hash(payload_of(&self.reading.call)?, "parentHash").ok()
    }

    /// Waits for the rest. Some threads go on with the signatures after this returns.
    pub fn finish(self) -> Option<Ahead> {
        let count = self.reading.order.len();
        let mut found = Vec::with_capacity(count);
        let pieces = 1..1 + self.reading.pieces.len();
        self.begun.each(pieces, false, |_, read| {
            if let Read::Transactions(some) = read {
                found.extend(some);
            }
            true
        });
        if found.len() != count {
            return None;
        }
        found.sort_by_key(|(index, _)| *index);
        let mut leaves = Vec::with_capacity(count);
        for (_, leaf) in found {
            leaves.push(leaf);
        }
        Some(Ahead {
            root: root_of_leaves(&leaves),
            transactions: Arc::clone(&self.reading.transactions),
            list: self.list,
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
            (
                String::from("timestamp"),
                Json::Text(String::from("0x68000000")),
            ),
            (
                String::from("gasLimit"),
                Json::Text(String::from("0x3938700")),
            ),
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
        let (readers, config) = (Readers::default(), Config::mainnet());
        for count in [1, 2, 7, 43, 130, 700] {
            let mut raw = Vec::new();
            let mut texts = Vec::new();
            for i in 0..count {
                let size = [20_000 / count, 110, 5880][i % 3] + i % 5;
                raw.push(vec![(i * 31) as u8; size]);
                texts.push(Json::Text(json::to_hex(&raw[i])));
            }
            let size: usize = raw.iter().map(|raw| 2 * raw.len() + 2).sum();
            let found = readers.read(&config, &call("engine_newPayloadV5", texts.clone()));
            assert_eq!(found.is_some(), size >= LEAST_TEXT || count >= ENOUGH);
            if let Some(found) = found.and_then(Underway::finish) {
                assert_eq!(found.root, ordered_root(&raw));
                assert_eq!(found.transactions.all_bytes().unwrap(), raw);
                let list = found.list.unwrap();
                assert_eq!((list.bytes, list.hash), (LIST.to_vec(), keccak256(&LIST)));
                // It isn't an access list, but that is for others to say.
                assert!(list.decoded.is_none());
            }
            let other = call("eth_call", texts.clone());
            assert!(readers.read(&config, &other).is_none());
            // Nothing comes of those with something wrong.
            for wrong in [Json::Null, Json::Text(String::from("0x0g"))] {
                texts[count / 2] = wrong;
                let wrong = call("engine_newPayloadV5", texts.clone());
                let found = readers.read(&config, &wrong);
                assert!(found.and_then(Underway::finish).is_none());
            }
        }
    }
}
