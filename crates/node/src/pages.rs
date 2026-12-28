// What users ask about blocks, transactions, receipts, logs and fees, in two steps. The first
// one needs the node, but it only looks up where things are. The second one reads them from the
// file and writes the answer. That is most of the work, and it needs nothing that others wait
// for. So many users get their answers at the same time, and none holds up the consensus layer.
//
// What was asked for lately stays by the block's hash, since what a block has never changes:
// answers as text, as in ethrex, and the blocks and receipts that others were made from, as in
// Reth. Many ask for one receipt of a block after another.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use chain::{Body, Config, Header, Receipt, decode_block, transaction_hash};
use evm::{Address, Fork, Hash, Log, Stop};
use json::{Json, write};
use threads::{Crew, Work, processors};
use u256::U256;

use crate::answer::{Answer, Failure, broken, fail};
use crate::node::Node;
use crate::show;
use crate::show::{LogPlace, Prices, View, wide};
use crate::store::{Extras, Place, Shelf};
use crate::users::{Filled, LogFilter, Waiting, no_receipts, rewards, rules, show_bad_blocks};
use crate::visit::{Question, stopped};

/// How many bytes of answers stay. A whole block takes about 250 kB as text, so this is more
/// than an hour of blocks. ethrex keeps as much of blocks alone, and Reth up to 3 GiB.
const MOST_ANSWERS: usize = 128 << 20;
/// And how many of what answers are made from.
const MOST_PARTS: usize = 64 << 20;
/// A single one can only have a part of that.
const MOST_OF_ONE: usize = MOST_PARTS / 8;
/// About what the maps need for each.
const SIZE_OF_KEY: usize = 200;
/// What a log needs besides its topics and data, and a receipt besides its logs.
const SIZE_OF_LOG: usize = 120;
const SIZE_OF_RECEIPT: usize = 80;
/// What a transaction needs besides its bytes.
const SIZE_OF_TRANSACTION: usize = 24;
/// From how many transactions on several threads write them, and how many threads at most.
const FEWEST: usize = 32;
const MOST_THREADS: usize = 8;
/// How many threads read blocks from the disk. All they do is wait for it, so this has nothing to
/// do with how many processors there are.
const READERS: usize = 24;
/// How many blocks are searched for logs before somebody looks at how many there are.
const AT_ONCE: usize = 64;
/// How many logs one answer can have.
const MOST_LOGS: usize = 10_000;
/// And how many bytes of text. A single log can have megabytes of data. A block by itself can have
/// more, so that users can get all of its logs. Its gas limits them.
const MOST_OF_LOGS: usize = 32 << 20;
/// How many of the lowest tips of a block show which one is enough.
const TIPS_OF_BLOCK: usize = 3;
/// Which tip to offer when there is nothing to go by.
const USUAL_TIP: u64 = 1_000_000;

/// What the sender of each transaction has paid to the coinbase for a unit of gas, with how
/// much gas it has used, from the lowest on.
type Tips = Arc<Vec<(U256, u64)>>;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    /// A block with only the hashes of its transactions.
    Short,
    Whole,
    Receipts,
    /// A fee history. Its key stands for the whole question.
    Fees,
    Tips,
    /// The block itself.
    Inside,
    /// Its receipts.
    Outcomes,
    /// The hashes of all transactions.
    Names,
}

impl Kind {
    /// Whether answers are made from it. A long search doesn't push out the answers.
    fn is_part(self) -> bool {
        matches!(self, Kind::Inside | Kind::Outcomes | Kind::Names)
    }
}

#[derive(Clone)]
enum Value {
    Text(Arc<String>),
    Tips(Tips),
    Inside(Arc<Inside>),
    Outcomes(Arc<Vec<Receipt>>),
    Names(Arc<Vec<Hash>>),
}

impl Value {
    fn size(&self) -> usize {
        let own = match self {
            Value::Text(text) => text.len(),
            Value::Tips(tips) => 40 * tips.len(),
            Value::Inside(inside) => {
                inside.size
                    + SIZE_OF_TRANSACTION * inside.body.transactions.len()
                    + 20 * inside.senders.len()
                    + 32 * inside.names.len()
            }
            Value::Outcomes(receipts) => {
                let mut sum = SIZE_OF_RECEIPT * receipts.len();
                for receipt in receipts.iter() {
                    for log in &receipt.logs {
                        sum += SIZE_OF_LOG + 32 * log.topics.len() + log.data.len();
                    }
                }
                sum
            }
            Value::Names(names) => 32 * names.len(),
        };
        own + SIZE_OF_KEY
    }
}

struct Kept {
    /// How many bytes stay.
    most: usize,
    /// With the time when somebody has asked for it last.
    all: BTreeMap<(Hash, Kind), (Value, u64)>,
    by_time: BTreeMap<u64, (Hash, Kind)>,
    time: u64,
    size: usize,
}

impl Kept {
    fn new(most: usize) -> Kept {
        Kept {
            most,
            all: BTreeMap::new(),
            by_time: BTreeMap::new(),
            time: 0,
            size: 0,
        }
    }

    fn find(&mut self, key: &(Hash, Kind)) -> Option<Value> {
        let (value, asked) = self.all.get_mut(key)?;
        self.by_time.remove(asked);
        self.time += 1;
        *asked = self.time;
        self.by_time.insert(self.time, *key);
        Some(value.clone())
    }

    fn add(&mut self, key: (Hash, Kind), value: Value) {
        if value.size() > MOST_OF_ONE || self.all.contains_key(&key) {
            return;
        }
        self.size += value.size();
        self.time += 1;
        self.by_time.insert(self.time, key);
        self.all.insert(key, (value, self.time));
        while self.size > self.most {
            let Some((_, oldest)) = self.by_time.pop_first() else {
                return;
            };
            if let Some((value, _)) = self.all.remove(&oldest) {
                self.size -= value.size();
            }
        }
    }
}

/// What all answers share.
pub struct Desk {
    answers: Mutex<Kept>,
    parts: Mutex<Kept>,
    crew: Crew,
}

impl Default for Desk {
    fn default() -> Desk {
        Desk {
            answers: Mutex::new(Kept::new(MOST_ANSWERS)),
            parts: Mutex::new(Kept::new(MOST_PARTS)),
            crew: Crew::new(),
        }
    }
}

impl Desk {
    fn kept(&self, kind: Kind) -> &Mutex<Kept> {
        match kind.is_part() {
            true => &self.parts,
            false => &self.answers,
        }
    }

    fn find(&self, hash: &Hash, kind: Kind) -> Option<Value> {
        self.kept(kind).lock().ok()?.find(&(*hash, kind))
    }

    fn add(&self, hash: &Hash, kind: Kind, value: Value) {
        if let Ok(mut kept) = self.kept(kind).lock() {
            kept.add((*hash, kind), value);
        }
    }

    /// The answer to the same question about fees, if it is still there.
    pub fn fees(&self, name: &Hash) -> Option<Arc<String>> {
        match self.find(name, Kind::Fees)? {
            Value::Text(text) => Some(text),
            _ => None,
        }
    }

    fn share_out<W: Work>(&self, work: W, pieces: usize, threads: usize) -> Vec<W::Done> {
        self.crew.share_out(Arc::new(work), pieces, threads)
    }

    /// How many threads look through these blocks: one for each that has to be read, or that many
    /// at most.
    fn readers(&self, pages: &[Page], kind: Kind) -> usize {
        let Ok(kept) = self.kept(kind).lock() else {
            return READERS;
        };
        let is_missing = |page: &&Page| !kept.all.contains_key(&(page.header.hash, kind));
        std::cmp::max(pages.iter().filter(is_missing).take(READERS).count(), 1)
    }
}

/// A block, and what it takes to read and show it.
#[derive(Clone)]
pub struct Page {
    pub header: Arc<Header>,
    pub fork: Fork,
    prices: Prices,
    /// Nothing for the first block, which isn't in the file.
    place: Option<Place>,
    shelf: Option<Shelf>,
    desk: Arc<Desk>,
}

/// The receipts of a block, and for each the gas and the logs that come before it.
type InOrder = (Arc<Vec<Receipt>>, Vec<(u64, usize)>);

/// Transactions or receipts of a block that are written one by one.
struct Writing {
    page: Page,
    inside: Arc<Inside>,
    receipts: Option<InOrder>,
}

/// What is in a block.
struct Inside {
    body: Body,
    /// How many bytes the block takes.
    size: usize,
    /// Who has sent its transactions, or nothing if that wasn't kept.
    senders: Vec<Address>,
    /// The hashes of its transactions, or nothing if those weren't kept.
    names: Vec<Hash>,
}

impl Inside {
    /// A transaction, and who has sent it if that is known.
    fn transaction(&self, index: usize) -> Option<(&[u8], Option<Address>)> {
        let raw = self.body.transactions.get(index)?;
        Some((raw, self.senders.get(index).copied()))
    }

    /// The hash of a transaction.
    fn name(&self, index: usize, fork: Fork) -> Option<Hash> {
        match self.names.get(index) {
            Some(name) => Some(*name),
            None => Some(transaction_hash(self.body.transactions.get(index)?, fork)),
        }
    }

    /// The hashes of all transactions.
    fn all_names(&self, fork: Fork) -> Vec<Hash> {
        let count = self.body.transactions.len();
        (0..count).filter_map(|i| self.name(i, fork)).collect()
    }
}

impl Work for Writing {
    type Own = ();
    type Done = Option<String>;

    fn start(&self) {}

    fn piece(&self, _: &mut (), index: usize) -> Option<String> {
        let (raw, sender) = self.inside.transaction(index)?;
        let view = self.page.view();
        let name = self.inside.name(index, view.fork)?;
        let shown = match &self.receipts {
            None => show::known_transaction(raw, view.fork, sender, &name, Some((view, index)))?,
            Some((receipts, before)) => {
                let (receipt, (gas, logs)) = (receipts.get(index)?, before.get(index)?);
                let place = LogPlace {
                    block: view,
                    transaction: name,
                    index,
                    before: *logs,
                };
                show::receipt(raw, sender, receipt, &place, *gas)?
            }
        };
        Some(write(&shown))
    }
}

fn damaged() -> Failure {
    broken(String::from("a block on disk is damaged"))
}

impl Page {
    pub fn find(node: &mut Node, hash: &Hash) -> Result<Option<Page>, Failure> {
        let known = match node.block(hash) {
            Some(known) => known,
            None => return Ok(None),
        };
        let prices = View::of(&known.header, &rules(node, &known.header)?).prices;
        let shelf = match &known.place {
            Some(place) => Some(node.shelf(place).map_err(broken)?),
            None => None,
        };
        Ok(Some(Page {
            header: known.header,
            fork: known.fork,
            prices,
            place: known.place,
            shelf,
            desk: Arc::clone(node.desk()),
        }))
    }

    pub fn view(&self) -> View<'_> {
        View {
            header: &self.header,
            fork: self.fork,
            prices: self.prices,
        }
    }

    fn inside(&self) -> Result<Arc<Inside>, Failure> {
        let hash = &self.header.hash;
        if let Some(Value::Inside(inside)) = self.desk.find(hash, Kind::Inside) {
            return Ok(inside);
        }
        let inside = self.read_inside()?;
        let value = Value::Inside(Arc::clone(&inside));
        self.desk.add(hash, Kind::Inside, value);
        Ok(inside)
    }

    fn read_inside(&self) -> Result<Arc<Inside>, Failure> {
        let (block, extras) = match (&self.shelf, &self.place) {
            (Some(shelf), Some(place)) => shelf.block_and_extras(place).map_err(broken)?,
            _ => (
                show::first_block(&self.header, self.fork),
                Extras::default(),
            ),
        };
        let body = decode_block(&block).map_err(|_| damaged())?;
        let count = body.transactions.len();
        Ok(Arc::new(Inside {
            body,
            size: block.len(),
            senders: extras.senders(count).to_vec(),
            names: extras.names(count).to_vec(),
        }))
    }

    fn receipts(&self) -> Result<Arc<Vec<Receipt>>, Failure> {
        let hash = &self.header.hash;
        if let Some(Value::Outcomes(receipts)) = self.desk.find(hash, Kind::Outcomes) {
            return Ok(receipts);
        }
        let (shelf, place) = match (&self.shelf, &self.place) {
            (Some(shelf), Some(place)) => (shelf, place),
            // The first block has no transactions.
            _ => return Ok(Arc::default()),
        };
        let encoded = shelf.receipts(place).map_err(broken)?;
        let mut out = Vec::new();
        for bytes in &encoded.ok_or(no_receipts())? {
            let receipt = Receipt::decode(bytes);
            out.push(receipt.map_err(|_| broken(String::from("a receipt on disk is damaged")))?);
        }
        let receipts = Arc::new(out);
        let value = Value::Outcomes(Arc::clone(&receipts));
        self.desk.add(hash, Kind::Outcomes, value);
        Ok(receipts)
    }

    /// Writes each transaction, or its receipt.
    fn write(
        &self,
        inside: Arc<Inside>,
        receipts: Option<Arc<Vec<Receipt>>>,
    ) -> Result<Vec<Json>, Failure> {
        let count = inside.body.transactions.len();
        let receipts = receipts.map(|receipts| {
            let (mut gas, mut logs) = (0, 0);
            let mut before = Vec::with_capacity(receipts.len());
            for receipt in receipts.iter() {
                before.push((gas, logs));
                gas = receipt.cumulative_gas;
                logs += receipt.logs.len();
            }
            (receipts, before)
        });
        let writing = Writing {
            page: self.clone(),
            inside,
            receipts,
        };
        let threads = match count >= FEWEST {
            true => (processors() / 2).clamp(1, MOST_THREADS),
            false => 1,
        };
        let mut out = Vec::with_capacity(count);
        for text in self.desk.share_out(writing, count, threads) {
            out.push(Json::Written(Arc::new(text.ok_or_else(damaged)?)));
        }
        Ok(out)
    }

    /// The block as text.
    fn block(&self, is_whole: bool) -> Result<Arc<String>, Failure> {
        let kind = match is_whole {
            true => Kind::Whole,
            false => Kind::Short,
        };
        let hash = &self.header.hash;
        if let Some(Value::Text(text)) = self.desk.find(hash, kind) {
            return Ok(text);
        }
        let inside = self.inside()?;
        let transactions = if is_whole {
            self.write(Arc::clone(&inside), None)?
        } else {
            show::names(&inside.all_names(self.fork))
        };
        let shown = show::block_with(self.view(), &inside.body, inside.size, transactions);
        let text = Arc::new(write(&shown));
        self.desk.add(hash, kind, Value::Text(Arc::clone(&text)));
        Ok(text)
    }

    /// The receipts of all transactions as text.
    fn all_receipts(&self) -> Result<Arc<String>, Failure> {
        let hash = &self.header.hash;
        if let Some(Value::Text(text)) = self.desk.find(hash, Kind::Receipts) {
            return Ok(text);
        }
        let receipts = self.receipts()?;
        let list = Json::List(self.write(self.inside()?, Some(receipts))?);
        let text = Arc::new(write(&list));
        let value = Value::Text(Arc::clone(&text));
        self.desk.add(hash, Kind::Receipts, value);
        Ok(text)
    }

    /// The receipt of one transaction, whose hash whoever asks has found.
    fn receipt(&self, inside: &Inside, index: usize, name: Hash) -> Answer {
        let receipts = self.receipts()?;
        let ((raw, sender), receipt) = match (inside.transaction(index), receipts.get(index)) {
            (Some(found), Some(receipt)) => (found, receipt),
            _ => return Ok(Json::Null),
        };
        let before = &receipts[..index];
        let place = LogPlace {
            block: self.view(),
            transaction: name,
            index,
            before: before.iter().map(|receipt| receipt.logs.len()).sum(),
        };
        let gas = before.last().map_or(0, |receipt| receipt.cumulative_gas);
        let shown = show::receipt(raw, sender, receipt, &place, gas);
        shown.ok_or(broken(String::from("a receipt on disk is damaged")))
    }

    /// The receipts of these transactions, or of all if there are none.
    pub fn receipts_of(&self, wanted: &BTreeSet<Hash>) -> Result<Vec<Json>, Failure> {
        let inside = self.inside()?;
        let mut out = Vec::new();
        for (index, name) in inside.all_names(self.fork).into_iter().enumerate() {
            if wanted.is_empty() || wanted.contains(&name) {
                out.push(self.receipt(&inside, index, name)?);
            }
        }
        Ok(out)
    }

    /// The block itself, for something that needs little of it. A search through many blocks
    /// would push out what others have asked for, so this doesn't keep it.
    fn glance(&self) -> Result<Arc<Inside>, Failure> {
        match self.desk.find(&self.header.hash, Kind::Inside) {
            Some(Value::Inside(inside)) => Ok(inside),
            _ => self.read_inside(),
        }
    }

    /// The hashes of all transactions, of which there are so many. Most of the time, this doesn't
    /// need the block.
    fn names(&self, count: usize) -> Result<Arc<Vec<Hash>>, Failure> {
        let hash = &self.header.hash;
        if let Some(Value::Names(names)) = self.desk.find(hash, Kind::Names) {
            return Ok(names);
        }
        let mut names = Vec::new();
        if let (Some(shelf), Some(place)) = (&self.shelf, &self.place) {
            names = shelf.extras(place).map_err(broken)?.names(count).to_vec();
        }
        if names.is_empty() {
            names = self.glance()?.all_names(self.fork);
        }
        let names = Arc::new(names);
        let value = Value::Names(Arc::clone(&names));
        self.desk.add(hash, Kind::Names, value);
        Ok(names)
    }

    /// The logs that somebody wants.
    pub fn logs(&self, filter: &LogFilter, is_removed: bool) -> Result<Vec<Json>, Failure> {
        let mut out = Vec::new();
        self.each_log(filter, |log, place, index| {
            out.push(show::log(log, place, index, is_removed))
        })?;
        Ok(out)
    }

    /// Gives away each log that somebody wants, with its place in the block.
    fn each_log<F>(&self, filter: &LogFilter, mut each: F) -> Result<(), Failure>
    where
        F: FnMut(&Log, &LogPlace, usize),
    {
        let receipts = self.receipts()?;
        // Most blocks whose bloom fits have none. Then nobody needs the hashes.
        let has_some = |receipt: &Receipt| receipt.logs.iter().any(|log| filter.fits(log));
        if !receipts.iter().any(has_some) {
            return Ok(());
        }
        let names = self.names(receipts.len())?;
        let mut before = 0;
        for (index, receipt) in receipts.iter().enumerate() {
            let place = LogPlace {
                block: self.view(),
                transaction: *names.get(index).ok_or_else(damaged)?,
                index,
                before: 0,
            };
            for (at, log) in receipt.logs.iter().enumerate() {
                if filter.fits(log) {
                    each(log, &place, before + at);
                }
            }
            before += receipt.logs.len();
        }
        Ok(())
    }

    fn tips(&self) -> Result<Tips, Failure> {
        let hash = &self.header.hash;
        if let Some(Value::Tips(tips)) = self.desk.find(hash, Kind::Tips) {
            return Ok(tips);
        }
        let receipts = self.receipts()?;
        let mut out = Vec::with_capacity(receipts.len());
        if !receipts.is_empty() {
            let inside = self.glance()?;
            let mut before = 0;
            for (raw, receipt) in inside.body.transactions.iter().zip(receipts.iter()) {
                let gas_used = receipt.cumulative_gas - before;
                if let Some(price) = show::price_of(raw, self.fork, &self.prices, gas_used) {
                    let tip = price.checked_sub(&self.prices.base_fee);
                    out.push((tip.unwrap_or(u256::ZERO), gas_used));
                }
                before = receipt.cumulative_gas;
            }
            out.sort();
        }
        let tips = Arc::new(out);
        let value = Value::Tips(Arc::clone(&tips));
        self.desk.add(hash, Kind::Tips, value);
        Ok(tips)
    }
}

/// Blocks that are searched for logs.
struct Search {
    pages: Vec<Page>,
    filter: Arc<LogFilter>,
    /// How many logs all have found so far.
    found: Arc<AtomicUsize>,
    /// How many bytes these take as text, and how many they may.
    size: Arc<AtomicUsize>,
    most: usize,
}

impl Search {
    fn is_full(&self) -> bool {
        self.found.load(Ordering::Relaxed) > MOST_LOGS
            || self.size.load(Ordering::Relaxed) > self.most
    }
}

/// The logs of a block as text, with a comma after each, and how many there are.
type Logs = (Vec<u8>, usize);

impl Work for Search {
    type Own = ();
    type Done = Result<Logs, Failure>;

    fn start(&self) {}

    fn piece(&self, _: &mut (), index: usize) -> Result<Logs, Failure> {
        let (mut out, mut count) = (Vec::new(), 0);
        // One block can have more logs than there is room for.
        if self.is_full() {
            return Ok((out, count));
        }
        self.pages[index].each_log(&self.filter, |log, place, at| {
            let is_full = self.size.load(Ordering::Relaxed) > self.most;
            if !is_full && self.found.fetch_add(1, Ordering::Relaxed) < MOST_LOGS {
                let before = out.len();
                show::put_log(&mut out, log, place, at, false);
                out.push(b',');
                self.size.fetch_add(out.len() - before, Ordering::Relaxed);
                count += 1;
            }
        })?;
        Ok((out, count))
    }
}

/// Blocks whose tips somebody wants.
struct Tipping {
    pages: Vec<Page>,
}

impl Work for Tipping {
    type Own = ();
    type Done = Result<Tips, Failure>;

    fn start(&self) {}

    fn piece(&self, _: &mut (), index: usize) -> Result<Tips, Failure> {
        self.pages[index].tips()
    }
}

/// The tips of some blocks. Whoever has asked gives up at some time.
fn all_tips(pages: &[Page], until: Instant) -> Result<Vec<Tips>, Failure> {
    let mut out = Vec::with_capacity(pages.len());
    for some in pages.chunks(AT_ONCE) {
        in_time(until)?;
        let work = Tipping {
            pages: some.to_vec(),
        };
        let desk = &some[0].desk;
        let threads = desk.readers(some, Kind::Tips);
        for tips in desk.share_out(work, some.len(), threads) {
            out.push(tips?);
        }
    }
    Ok(out)
}

fn in_time(until: Instant) -> Result<(), Failure> {
    if Instant::now() > until {
        return Err(fail(-32000, "this takes too long"));
    }
    Ok(())
}

/// What is left to do for an answer once the node has said where things are.
pub enum Plan {
    /// Nothing.
    Ready(Json),
    Block {
        page: Page,
        is_whole: bool,
    },
    Receipts(Page),
    /// A transaction by its place.
    Transaction {
        page: Page,
        index: usize,
    },
    /// A transaction by its hash, or its receipt.
    Named {
        hash: Hash,
        /// Where it can be.
        places: Vec<(Page, usize)>,
        is_receipt: bool,
        /// The answer if it isn't in any of them.
        otherwise: Json,
    },
    Logs {
        pages: Vec<Page>,
        filter: LogFilter,
        until: Instant,
    },
    /// The rest of a fee history: the rewards of these blocks.
    Fees {
        name: Hash,
        members: Vec<(&'static str, Json)>,
        pages: Vec<Page>,
        percentiles: Vec<u64>,
        until: Instant,
    },
    /// Something about the state.
    Question(Box<Question>),
    Filled(Box<Filled>),
    /// What waits in the pool.
    Waiting(Box<Waiting>),
    BadBlocks {
        blocks: Vec<Vec<u8>>,
        config: Box<Config>,
    },
    /// The price that is good for a new transaction: this and a good tip.
    Price {
        base_fee: U256,
        pages: Vec<Page>,
        until: Instant,
    },
}

/// A tip that has been enough in some blocks.
pub fn good_tip(pages: &[Page], until: Instant) -> Result<U256, Failure> {
    let mut found = Vec::new();
    for tips in all_tips(pages, until)? {
        for (tip, _) in tips.iter().take(TIPS_OF_BLOCK) {
            if !tip.is_zero() {
                found.push(*tip);
            }
        }
    }
    if found.is_empty() {
        return Ok(U256::from_u64(USUAL_TIP));
    }
    found.sort();
    Ok(found[(found.len() - 1) * 6 / 10])
}

impl Plan {
    /// Does the rest. It needs no node. Only a question about the state may have to stop.
    pub fn finish(self) -> Result<Answer, Stop> {
        match self {
            Plan::Question(question) => question.answer(),
            Plan::Filled(filled) => filled.answer(),
            plan => Ok(plan.read()),
        }
    }

    fn read(self) -> Answer {
        match self {
            Plan::Ready(answer) => Ok(answer),
            Plan::Question(question) => question.answer().unwrap_or_else(|stop| Err(stopped(stop))),
            Plan::Filled(filled) => filled.answer().unwrap_or_else(|stop| Err(stopped(stop))),
            Plan::Waiting(waiting) => waiting.show(),
            Plan::BadBlocks { blocks, config } => show_bad_blocks(&blocks, &config),
            Plan::Block { page, is_whole } => Ok(Json::Written(page.block(is_whole)?)),
            Plan::Receipts(page) => Ok(Json::Written(page.all_receipts()?)),
            Plan::Transaction { page, index } => {
                let inside = page.inside()?;
                let place = Some((page.view(), index));
                let shown = match (inside.transaction(index), inside.name(index, page.fork)) {
                    (Some((raw, sender)), Some(name)) => {
                        show::known_transaction(raw, page.fork, sender, &name, place)
                    }
                    _ => None,
                };
                Ok(shown.unwrap_or(Json::Null))
            }
            Plan::Named {
                hash,
                places,
                is_receipt,
                otherwise,
            } => {
                for (page, index) in &places {
                    let inside = page.inside()?;
                    let (raw, sender) = match inside.transaction(*index) {
                        Some(found) if inside.name(*index, page.fork) == Some(hash) => found,
                        _ => continue,
                    };
                    if is_receipt {
                        return page.receipt(&inside, *index, hash);
                    }
                    let place = Some((page.view(), *index));
                    let shown = show::known_transaction(raw, page.fork, sender, &hash, place);
                    return Ok(shown.unwrap_or(Json::Null));
                }
                Ok(otherwise)
            }
            Plan::Logs {
                pages,
                filter,
                until,
            } => {
                let filter = Arc::new(filter);
                let found = Arc::new(AtomicUsize::new(0));
                let all = Arc::new(AtomicUsize::new(0));
                let most = match pages.len() {
                    1 => usize::MAX,
                    _ => MOST_OF_LOGS,
                };
                let (mut parts, mut size, mut count) = (Vec::new(), 2, 0);
                for some in pages.chunks(AT_ONCE) {
                    in_time(until)?;
                    let search = Search {
                        pages: some.to_vec(),
                        filter: Arc::clone(&filter),
                        found: Arc::clone(&found),
                        size: Arc::clone(&all),
                        most,
                    };
                    let desk = &some[0].desk;
                    let threads = desk.readers(some, Kind::Outcomes);
                    for logs in desk.share_out(search, some.len(), threads) {
                        let (part, more) = logs?;
                        size += part.len();
                        count += more;
                        parts.push(part);
                    }
                    if found.load(Ordering::Relaxed) > MOST_LOGS {
                        return Err(fail(-32005, "more than 10000 logs"));
                    }
                    if all.load(Ordering::Relaxed) > most {
                        return Err(fail(-32005, "more than 32 MiB of logs"));
                    }
                }
                let mut out = Vec::with_capacity(size);
                out.push(b'[');
                // Each part goes as soon as it is copied.
                for part in parts {
                    out.extend_from_slice(&part);
                }
                // The last comma.
                if count > 0 {
                    out.pop();
                }
                out.push(b']');
                // Logs only have names and digits.
                let text = String::from_utf8(out).unwrap_or_default();
                Ok(Json::Written(Arc::new(text)))
            }
            Plan::Fees {
                name,
                mut members,
                pages,
                percentiles,
                until,
            } => {
                let mut all = Vec::with_capacity(pages.len());
                for tips in all_tips(&pages, until)? {
                    all.push(rewards(&tips, &percentiles));
                }
                members.push(("reward", Json::List(all)));
                let text = Arc::new(write(&show::object(members)));
                if let Some(page) = pages.first() {
                    let value = Value::Text(Arc::clone(&text));
                    page.desk.add(&name, Kind::Fees, value);
                }
                Ok(Json::Written(text))
            }
            Plan::Price {
                base_fee,
                pages,
                until,
            } => Ok(wide(&base_fee.wrapping_add(&good_tip(&pages, until)?))),
        }
    }
}
