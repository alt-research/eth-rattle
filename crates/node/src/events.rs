// What happens to the chain and to the pool, for users who wait for that. They ask
// now and then with a filter, or a connection reads a filter for them: that is a
// subscription.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use evm::Hash;
use hashes::keccak256;
use json::Json;

use crate::answer::{Failure, fail, parameter, to_hash, to_number, wrong};
use crate::calls::given;
use crate::node::Node;
use crate::pages::Page;
use crate::show::{data, object, quantity, text};
use crate::users::{LogFilter, progress, read_log_filter, show_header, show_waiting};

/// How many events are kept.
const MOST_EVENTS: usize = 1 << 16;
const MOST_FILTERS: usize = 1024;
/// How long about the text of all news is that comes at once, and how many milliseconds the node
/// may be needed for that. The next time has the rest.
const MOST_NEWS: usize = 16_000_000;
const MOST_TIME: u64 = 100;
/// How many subscriptions a connection can have, and how many addresses and topics in all of
/// them.
const MOST_SUBSCRIPTIONS: usize = 128;
const MOST_WANTED: usize = 10_000;
/// The receipts of how many transactions somebody can wait for, as in geth.
const MOST_RECEIPTS: usize = 200;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Event {
    Added(Hash),
    /// A block has left the chain.
    Removed(Hash),
    /// A transaction waits for a block.
    Waits(Hash),
}

/// The last events, with numbers that go up by one.
#[derive(Default)]
pub struct Events {
    kept: BTreeMap<u64, Event>,
    next: u64,
}

impl Events {
    pub fn add(&mut self, event: Event) {
        self.kept.insert(self.next, event);
        self.next += 1;
        if self.kept.len() > MOST_EVENTS {
            self.kept.pop_first();
        }
    }

    /// The number of the next event.
    pub fn next(&self) -> u64 {
        self.next
    }

    /// The event with this number, if it is still here.
    fn get(&self, number: u64) -> Option<Event> {
        self.kept.get(&number).copied()
    }
}

/// What somebody wants to know.
enum Kind {
    /// The hashes of new blocks.
    Blocks,
    /// Their headers.
    Headers,
    /// New transactions in the pool, or only their hashes.
    Transactions { whole: bool },
    Logs {
        filter: LogFilter,
        /// The numbers of the first and last block, if it matters.
        first: Option<u64>,
        last: Option<u64>,
        /// How the user has called these blocks, for all logs since the first one.
        range: Vec<(&'static str, Json)>,
    },
    /// The receipts of these transactions, or of all if there are none, in one list for
    /// each block.
    Receipts { of: BTreeSet<Hash> },
    /// Whether the node is behind, and what it has said of that last.
    Syncing { said: Option<bool> },
}

/// Something that somebody waits for, and how far they have read.
pub struct Filter {
    kind: Kind,
    next: u64,
    /// The number of the request that has asked last.
    asked: u64,
}

/// The filters of users who ask for news.
#[derive(Default)]
pub struct Filters {
    kept: BTreeMap<u64, Filter>,
    made: u64,
    asked: u64,
    /// The names of filters come from this.
    secret: Option<[u8; 32]>,
}

impl Filters {
    /// A name for a new filter. All users share the filters, so nobody should be able to guess
    /// the names of others: whoever has one can take its news, or end it.
    fn next_name(&mut self) -> Result<u64, Failure> {
        let mut bytes = [0; 40];
        let (secret, count) = bytes.split_at_mut(32);
        match &self.secret {
            Some(known) => secret.copy_from_slice(known),
            None => {
                let mut new = [0; 32];
                File::open("/dev/urandom")
                    .and_then(|mut file| file.read_exact(&mut new))
                    .map_err(|_| fail(-32603, "there are no random numbers"))?;
                secret.copy_from_slice(&new);
                self.secret = Some(new);
            }
        }
        self.made += 1;
        count.copy_from_slice(&self.made.to_be_bytes());
        let mut name = 0;
        for byte in &keccak256(&bytes)[..8] {
            name = name << 8 | *byte as u64;
        }
        Ok(name)
    }
}

/// How much news there may still be.
struct Room {
    left: usize,
    until: Instant,
}

impl Room {
    fn new() -> Room {
        Room {
            left: MOST_NEWS,
            until: Instant::now() + Duration::from_millis(MOST_TIME),
        }
    }

    /// Whether the rest has to wait, since there is a lot already or others want the node.
    fn is_over(&self, node: &Node) -> bool {
        self.left == 0 || node.urgent.load(Ordering::Relaxed) > 0 || Instant::now() > self.until
    }

    /// Adds something as text, which takes less memory than the tree.
    fn put(&mut self, out: &mut Vec<Json>, news: Json) {
        let text = json::write(&news);
        self.left = self.left.saturating_sub(text.len());
        out.push(Json::Written(Arc::new(text)));
    }
}

impl Filter {
    fn new(node: &Node, kind: Kind) -> Filter {
        Filter {
            kind,
            next: node.events.next(),
            asked: 0,
        }
    }

    /// What has happened since the last time, or nothing if that was too long ago. It is about
    /// one event at least.
    fn news(&mut self, node: &mut Node, room: &mut Room) -> Result<Option<Vec<Json>>, Failure> {
        let mut out = Vec::new();
        if let Kind::Syncing { said } = &mut self.kind {
            self.next = node.events.next();
            if *said != Some(node.is_behind) {
                *said = Some(node.is_behind);
                out.push(if node.is_behind {
                    object(vec![
                        ("syncing", Json::Bool(true)),
                        ("status", progress(node)),
                    ])
                } else {
                    Json::Bool(false)
                });
            }
            return Ok(Some(out));
        }
        while self.next < node.events.next() {
            let event = match node.events.get(self.next) {
                Some(event) => event,
                None => return Ok(None),
            };
            self.next += 1;
            match (&self.kind, event) {
                (Kind::Blocks, Event::Added(block)) => room.put(&mut out, data(&block)),
                (Kind::Headers, Event::Added(block)) => {
                    if let Some(header) = show_header(node, &block)? {
                        room.put(&mut out, header);
                    }
                }
                (Kind::Transactions { whole: false }, Event::Waits(hash)) => {
                    room.put(&mut out, data(&hash));
                }
                (Kind::Transactions { whole: true }, Event::Waits(hash)) => {
                    if let Some(transaction) = show_waiting(node, &hash)? {
                        room.put(&mut out, transaction);
                    }
                }
                (Kind::Receipts { of }, Event::Added(block)) => {
                    // Nobody knows the receipts of blocks that have only been stored.
                    let was_run = node.block(&block).is_some_and(|known| known.was_run());
                    let wanted = match Page::find(node, &block)? {
                        Some(page) if was_run => page.receipts_of(of)?,
                        _ => Vec::new(),
                    };
                    if !wanted.is_empty() {
                        room.put(&mut out, Json::List(wanted));
                    }
                }
                (
                    Kind::Logs {
                        filter,
                        first,
                        last,
                        ..
                    },
                    Event::Added(block) | Event::Removed(block),
                ) => {
                    let is_wanted = match node.block(&block) {
                        Some(known) => {
                            let number = known.header.number;
                            // Nobody knows the logs of blocks that have only been stored.
                            known.was_run()
                                && first.is_none_or(|first| first <= number)
                                && last.is_none_or(|last| number <= last)
                                && filter.may_be_in(&known.header.logs_bloom)
                        }
                        None => false,
                    };
                    if is_wanted {
                        let is_removed = event == Event::Removed(block);
                        if let Some(page) = Page::find(node, &block)? {
                            for log in page.logs(filter, is_removed)? {
                                room.put(&mut out, log);
                            }
                        }
                    }
                }
                _ => (),
            }
            if room.is_over(node) {
                break;
            }
        }
        Ok(Some(out))
    }
}

/// Reads what logs somebody wants to hear of. Only numbers of blocks count, since
/// the newest one is always another one.
fn wanted_logs(request: &Json) -> Result<Kind, Failure> {
    if given(request, "blockHash").is_some() {
        return Err(wrong("new logs aren't in a block that is there"));
    }
    let number = |name: &str| -> Result<Option<u64>, Failure> {
        match request.get(name) {
            Some(Json::Text(value)) if value.starts_with("0x") => {
                Ok(Some(to_number(&Json::Text(value.clone()))?))
            }
            Some(Json::Text(value)) if value == "earliest" => Ok(Some(0)),
            _ => Ok(None),
        }
    };
    let (first, last) = (number("fromBlock")?, number("toBlock")?);
    if let (Some(first), Some(last)) = (first, last) {
        if first > last {
            return Err(wrong("the range ends before it starts"));
        }
    }
    let mut range = Vec::new();
    for name in ["fromBlock", "toBlock"] {
        match request.get(name) {
            // The names of blocks and their numbers are short.
            Some(Json::Text(value)) if value.len() < 20 => range.push((name, text(value))),
            None | Some(Json::Null) => {}
            _ => return Err(wrong(name)),
        }
    }
    Ok(Kind::Logs {
        filter: read_log_filter(request)?,
        first,
        last,
        range,
    })
}

/// Reads of which transactions somebody wants the receipts.
fn wanted_receipts(request: Option<&Json>) -> Result<Kind, Failure> {
    let hashes = match request.and_then(|request| request.get("transactionHashes")) {
        Some(Json::List(hashes)) => hashes.as_slice(),
        Some(Json::Null) | None => &[],
        Some(_) => return Err(wrong("the hashes of transactions have to be in a list")),
    };
    if hashes.len() > MOST_RECEIPTS {
        return Err(wrong("these are too many transactions"));
    }
    let mut of = BTreeSet::new();
    for hash in hashes {
        of.insert(to_hash(hash)?);
    }
    Ok(Kind::Receipts { of })
}

fn wants_whole(value: Option<&Json>) -> bool {
    matches!(value, Some(Json::Bool(true)))
}

fn no_filter() -> Failure {
    fail(-32000, "filter not found")
}

/// Answers the methods for filters.
pub fn answer_filters(node: &mut Node, method: &str, parameters: &[Json]) -> Result<Json, Failure> {
    let kind = match method {
        "eth_newBlockFilter" => Kind::Blocks,
        "eth_newPendingTransactionFilter" => Kind::Transactions {
            whole: wants_whole(parameters.first()),
        },
        "eth_newFilter" => wanted_logs(parameter(parameters, 0, "the filter")?)?,
        _ => return answer_filter(node, method, parameters),
    };
    let mut filter = Filter::new(node, kind);
    let filters = &mut node.filters;
    let id = filters.next_name()?;
    if filters.kept.len() >= MOST_FILTERS {
        // The one goes that nobody has asked for the longest time.
        let mut oldest = None;
        for (id, filter) in &filters.kept {
            match oldest {
                Some((_, asked)) if asked <= filter.asked => (),
                _ => oldest = Some((*id, filter.asked)),
            }
        }
        if let Some((id, _)) = oldest {
            filters.kept.remove(&id);
        }
    }
    filters.asked += 1;
    filter.asked = filters.asked;
    filters.kept.insert(id, filter);
    Ok(quantity(id))
}

/// Answers the methods for a filter that is there.
fn answer_filter(node: &mut Node, method: &str, parameters: &[Json]) -> Result<Json, Failure> {
    let id = to_number(parameter(parameters, 0, "the filter")?)?;
    if method == "eth_uninstallFilter" {
        return Ok(Json::Bool(node.filters.kept.remove(&id).is_some()));
    }
    // It is away while the node looks for what it wants.
    let mut filter = node.filters.kept.remove(&id).ok_or(no_filter())?;
    node.filters.asked += 1;
    filter.asked = node.filters.asked;
    let result = filter.news(node, &mut Room::new());
    if let Ok(None) = result {
        return Err(no_filter());
    }
    node.filters.kept.insert(id, filter);
    Ok(Json::List(result?.unwrap_or_default()))
}

/// Which logs a filter is about.
pub fn wanted_by_filter(node: &mut Node, parameters: &[Json]) -> Result<Json, Failure> {
    let id = to_number(parameter(parameters, 0, "the filter")?)?;
    node.filters.asked += 1;
    let filter = node.filters.kept.get_mut(&id).ok_or(no_filter())?;
    filter.asked = node.filters.asked;
    match &filter.kind {
        Kind::Logs { filter, range, .. } => {
            let mut members = filter.show();
            members.extend(range.iter().cloned());
            Ok(object(members))
        }
        _ => Err(no_filter()),
    }
}

/// What a connection waits for.
#[derive(Default)]
pub struct Subscriptions {
    kept: BTreeMap<u64, Filter>,
    made: u64,
}

impl Subscriptions {
    pub fn is_empty(&self) -> bool {
        self.kept.is_empty()
    }

    /// Answers `eth_subscribe` and `eth_unsubscribe`.
    pub fn answer(
        &mut self,
        node: &Node,
        method: &str,
        parameters: &[Json],
    ) -> Result<Json, Failure> {
        let first = parameter(parameters, 0, "what to wait for")?;
        if method == "eth_unsubscribe" {
            return match self.kept.remove(&to_number(first)?) {
                Some(_) => Ok(Json::Bool(true)),
                None => Err(fail(-32000, "subscription not found")),
            };
        }
        if self.kept.len() >= MOST_SUBSCRIPTIONS {
            return Err(fail(-32000, "too many subscriptions"));
        }
        let kind = match first.text() {
            Some("newHeads") => Kind::Headers,
            Some("newPendingTransactions") => Kind::Transactions {
                whole: wants_whole(parameters.get(1)),
            },
            Some("logs") => match parameters.get(1) {
                Some(request) => wanted_logs(request)?,
                None => wanted_logs(&Json::Object(Vec::new()))?,
            },
            Some("transactionReceipts") => wanted_receipts(parameters.get(1))?,
            Some("syncing") => Kind::Syncing { said: None },
            _ => return Err(wrong("there is no such subscription")),
        };
        let size = |kind: &Kind| match kind {
            Kind::Logs { filter, .. } => filter.size(),
            _ => 0,
        };
        let others: usize = self.kept.values().map(|filter| size(&filter.kind)).sum();
        if others + size(&kind) > MOST_WANTED {
            return Err(fail(-32000, "too many addresses and topics"));
        }
        self.made += 1;
        self.kept.insert(self.made, Filter::new(node, kind));
        Ok(quantity(self.made))
    }

    /// The messages for what has happened since the last time, or nothing if that
    /// was too long ago.
    pub fn news(&mut self, node: &mut Node) -> Option<Vec<Json>> {
        let mut out = Vec::new();
        let mut room = Room::new();
        for (id, filter) in self.kept.iter_mut() {
            if room.is_over(node) {
                break;
            }
            for news in filter.news(node, &mut room).ok()?? {
                out.push(object(vec![
                    ("jsonrpc", text("2.0")),
                    ("method", text("eth_subscription")),
                    (
                        "params",
                        object(vec![("subscription", quantity(*id)), ("result", news)]),
                    ),
                ]));
            }
        }
        Some(out)
    }
}
