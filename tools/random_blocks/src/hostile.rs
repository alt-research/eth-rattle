//! Blocks, access lists, states and messages for the guest that somebody has changed on
//! purpose. None may stop the client, and none may be right in one way and wrong in another.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use chain::{Config, Error, Extras, Head, Header, Rules, Transaction, decode_block, encode_block};
use engine::run_guest;
use evm::{Accesses, Fork, Witness};
use hashes::keccak256;
use rlp::{Reader, put_bytes, put_list};

use crate::conflicts::{Case, Round};
use crate::dice::Dice;

/// What an encoding has in it.
enum Item {
    Bytes(Vec<u8>),
    List(Vec<Item>),
    /// Something that isn't written as it has to be, or nothing at all.
    Raw(Vec<u8>),
}

fn read(reader: &mut Reader<'_>) -> Option<Item> {
    if !reader.next_is_list() {
        return Some(Item::Bytes(reader.bytes().ok()?.to_vec()));
    }
    let mut inner = reader.list().ok()?;
    let mut items = Vec::new();
    while !inner.is_empty() {
        items.push(read(&mut inner)?);
    }
    Some(Item::List(items))
}

fn parse(bytes: &[u8]) -> Option<Item> {
    let mut reader = Reader::new(bytes);
    let item = read(&mut reader)?;
    reader.is_empty().then_some(item)
}

impl Item {
    fn put(&self, out: &mut Vec<u8>) {
        match self {
            Item::Bytes(bytes) => put_bytes(out, bytes),
            Item::Raw(bytes) => out.extend_from_slice(bytes),
            Item::List(items) => {
                let mut inner = Vec::new();
                for item in items {
                    item.put(&mut inner);
                }
                put_list(out, &inner);
            }
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.put(&mut out);
        out
    }

    /// Changes one thing somewhere in it.
    fn change(&mut self, dice: &mut Dice) {
        if let Item::List(items) = self
            && !items.is_empty()
            && !dice.one_in(6)
        {
            let place = dice.below(items.len() as u64) as usize;
            return items[place].change(dice);
        }
        if dice.one_in(12) {
            *self = Item::Raw(wrong_encoding(&self.encode(), dice));
            return;
        }
        match self {
            Item::Bytes(bytes) => change_bytes(bytes, dice),
            Item::List(items) => change_list(items, dice),
            Item::Raw(_) => (),
        }
    }
}

fn change_bytes(bytes: &mut Vec<u8>, dice: &mut Dice) {
    // The accounts in a trie are lists in bytes.
    if let (false, Some(mut inner @ Item::List(_))) = (dice.one_in(4), parse(bytes)) {
        inner.change(dice);
        *bytes = inner.encode();
        return;
    }
    let place = dice.below(bytes.len().max(1) as u64) as usize;
    match dice.below(7) {
        0 | 1 if !bytes.is_empty() => bytes[place] ^= 1 << dice.below(8),
        2 => bytes.truncate(place),
        3 => bytes.push(dice.any() as u8),
        4 => bytes.insert(0, 0),
        5 => {
            // A number of any size
            let size = dice.below(9) as usize;
            *bytes = dice.any().to_be_bytes()[..size].to_vec();
        }
        _ => *bytes = vec![0xff; [1, 2, 4, 8, 32][dice.below(5) as usize]],
    }
}

fn change_list(items: &mut Vec<Item>, dice: &mut Dice) {
    let count = items.len() as u64;
    let place = dice.below(count.max(1)) as usize;
    match dice.below(6) {
        0 if count > 0 => {
            items.remove(place);
        }
        1 if count > 0 => {
            let copy = parse(&items[place].encode()).unwrap_or(Item::List(Vec::new()));
            items.insert(place, copy);
        }
        2 if count > 1 => items.swap(place, (place + 1) % count as usize),
        3 => items.push(Item::Bytes(Vec::new())),
        4 => items.push(Item::List(Vec::new())),
        _ => {
            let all = std::mem::take(items);
            items.push(Item::List(all));
        }
    }
}

/// The same value in a longer way, or the start of something that doesn't end.
fn wrong_encoding(right: &[u8], dice: &mut Dice) -> Vec<u8> {
    let base = if right[0] >= 0xc0 { 0xf7 } else { 0xb7 };
    let mut out = match dice.below(4) {
        0 => vec![base + 1, right.len() as u8],
        1 => vec![base + 2, 0, right.len() as u8],
        2 => vec![base + 8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        _ => vec![0x81],
    };
    out.extend_from_slice(right);
    out
}

/// Something in the encoded bytes, or in what they stand for.
pub fn changed(bytes: &[u8], dice: &mut Dice) -> Vec<u8> {
    if let (false, Some(mut item)) = (dice.one_in(5), parse(bytes)) {
        for _ in 0..1 + dice.below(2) {
            item.change(dice);
        }
        return item.encode();
    }
    let mut out = bytes.to_vec();
    if !out.is_empty() {
        let place = dice.below(out.len() as u64) as usize;
        match dice.below(3) {
            0 => out.truncate(place),
            _ => out[place] ^= 1 << dice.below(8),
        }
    }
    out
}

/// What was found of all, and what took longest.
#[derive(Default)]
struct Found {
    counts: BTreeMap<String, usize>,
    longest: (Duration, String),
}

impl Found {
    fn note(&mut self, kind: &str, result: &Result<(), Error>) {
        let what = match result {
            Ok(()) => "valid",
            Err(Error::Unknown(_)) => "can't be checked",
            Err(_) => "invalid",
        };
        *self.counts.entry(format!("{kind}: {what}")).or_default() += 1;
    }

    fn took(&mut self, time: Duration, kind: &str, place: &str) {
        if time > self.longest.0 {
            self.longest = (time, format!("{kind}, {place}"));
        }
    }

    /// Runs a block alone, with threads, and by its list if there is one. Whoever gives one
    /// that is right and another that is wrong can't be trusted.
    fn compare(
        &mut self,
        config: &Config,
        head: &Head,
        block: &[u8],
        list: &[u8],
        kind: &str,
        place: &str,
    ) -> Result<(), Error> {
        let start = Instant::now();
        let alone = head.clone().witness(config, block).map(|_| ());
        self.note(kind, &alone);
        for threads in [0, 4] {
            if threads > 0 && list.is_empty() {
                continue;
            }
            let extras = Extras {
                access_list: if threads > 0 { list } else { &[] },
                threads,
                ..Extras::default()
            };
            let other = head.clone().advance(config, block, extras).map(|_| ());
            let is_open = |result| matches!(result, &Err(Error::Unknown(_)));
            assert!(
                alone.is_ok() == other.is_ok() || is_open(&alone) || is_open(&other),
                "{kind}, {place}: with {threads} threads {other:?}, alone {alone:?}"
            );
        }
        self.took(start.elapsed(), kind, place);
        alone
    }
}

/// A block after which everything is written again.
fn check_block(found: &mut Found, round: &Round, dice: &mut Dice, place: &str) {
    let config = &round.network.config;
    let block = changed(&round.case.encode(&round.network.rules), dice);
    if let Ok(body) = decode_block(&block)
        && let (Ok((header, rules)), true) =
            (Header::decode(&body.header, config), body.ommers.is_empty())
    {
        let withdrawals = body.withdrawals.as_deref();
        let again = encode_block(&header.encode(rules.fork), &body.transactions, withdrawals);
        assert_eq!(again, block, "{place}: a block has two encodings");
    }
    let result = found.compare(config, &round.head, &block, &[], "blocks", place);
    assert!(
        !matches!(result, Err(Error::Unknown(_))),
        "{place}: unknown"
    );
}

fn check_list(found: &mut Found, round: &Round, dice: &mut Dice, place: &str) {
    let mut case = round.case.clone();
    case.list = changed(&case.list, dice);
    if let Ok(list) = Accesses::decode(&case.list) {
        assert_eq!(
            list.encode(),
            case.list,
            "{place}: a list has two encodings"
        );
    }
    case.header.access_list_hash = keccak256(&case.list);
    let block = case.encode(&round.network.rules);
    let config = &round.network.config;
    let result = found.compare(config, &round.head, &block, &case.list, "lists", place);
    assert_eq!(result.is_ok(), case.list == round.case.list, "{place}");
}

/// Changes a node, and all above it up to the root, so that all hashes are right.
fn change_node(nodes: &mut [Vec<u8>], root: &mut [u8; 32], dice: &mut Dice) {
    let mut place = dice.below(nodes.len() as u64) as usize;
    let mut old = keccak256(&nodes[place]);
    nodes[place] = changed(&nodes[place], dice);
    // Nobody is above more than a few dozen others.
    for _ in 0..200 {
        let new = keccak256(&nodes[place]);
        if *root == old {
            *root = new;
            return;
        }
        let mut above = None;
        for (index, node) in nodes.iter_mut().enumerate() {
            if let Some(at) = node.windows(32).position(|part| part == old) {
                let before = keccak256(node);
                node[at..at + 32].copy_from_slice(&new);
                above = Some((index, before));
                break;
            }
        }
        match above {
            Some(next) => (place, old) = next,
            None => return,
        }
    }
}

/// A block after one that nobody has ever seen, whose state isn't as a state has to be.
fn check_state(found: &mut Found, round: &Round, witness: &Witness, dice: &mut Dice, place: &str) {
    let (config, rules) = (&round.network.config, &round.network.rules);
    let mut parent = round.head.header.clone();
    let mut nodes = witness.nodes.clone();
    if nodes.is_empty() {
        return;
    }
    for _ in 0..1 + dice.below(3) {
        change_node(&mut nodes, &mut parent.state_root, dice);
    }
    let raw = parent.encode(round.network.before.fork);
    let (parent, _) = Header::decode(&raw, config).expect("only another root");
    let mut case = round.case.clone();
    case.header.parent_hash = parent.hash;
    let head = Head::from_witness(vec![parent], nodes, witness.codes.clone());
    let head = head.expect("one header");
    let block = case.encode(rules);
    // It can still be valid, such as with another value in a slot that the block writes.
    let _ = found.compare(config, &head, &block, &case.list, "states", place);
}

// Messages for the guest, in SSZ.

/// Fields of which some have no fixed size: those are only named in front.
fn fields(all: &[(bool, Vec<u8>)]) -> Vec<u8> {
    let mut at = 0;
    for (is_fixed, bytes) in all {
        at += if *is_fixed { bytes.len() } else { 4 };
    }
    let (mut front, mut back) = (Vec::new(), Vec::new());
    for (is_fixed, bytes) in all {
        if *is_fixed {
            front.extend_from_slice(bytes);
        } else {
            front.extend_from_slice(&((at + back.len()) as u32).to_le_bytes());
            back.extend_from_slice(bytes);
        }
    }
    front.extend(back);
    front
}

fn items(all: &[Vec<u8>]) -> Vec<u8> {
    let all: Vec<_> = all.iter().map(|one| (false, one.clone())).collect();
    fields(&all)
}

/// `parent` is the encoded header of the block before.
fn message(case: &Case, rules: &Rules, parent: Vec<u8>, witness: &Witness) -> Vec<u8> {
    let header = &case.header;
    let fixed = |bytes: &[u8]| (true, bytes.to_vec());
    let number = |value: u64| (true, value.to_le_bytes().to_vec());
    let mut base_fee = header.base_fee.to_be_bytes();
    base_fee.reverse();
    let mut withdrawals = Vec::new();
    for raw in &case.withdrawals {
        let mut one = Reader::of_list(raw).expect("its own withdrawal");
        for _ in 0..2 {
            withdrawals.extend_from_slice(&one.u64().expect("a number").to_le_bytes());
        }
        withdrawals.extend_from_slice(&one.address().expect("an address"));
        withdrawals.extend_from_slice(&one.u64().expect("a number").to_le_bytes());
    }
    let payload = fields(&[
        fixed(&header.parent_hash),
        fixed(&header.coinbase),
        fixed(&header.state_root),
        fixed(&header.receipts_root),
        fixed(&header.logs_bloom),
        fixed(&header.prev_randao),
        number(header.number),
        number(header.gas_limit),
        number(header.gas_used),
        number(header.timestamp),
        (false, header.extra_data.clone()),
        fixed(&base_fee),
        fixed(&header.hash),
        (false, items(&case.transactions)),
        (false, withdrawals),
        number(header.blob_gas_used),
        number(header.excess_blob_gas),
        (false, case.list.clone()),
        number(header.slot_number),
    ]);
    let mut blobs = Vec::new();
    for raw in &case.transactions {
        let read = Transaction::decode(raw, rules.fork).expect("its own transaction");
        blobs.extend(read.blob_hashes.concat());
    }
    let mut requests = vec![(false, Vec::new()); 5];
    for request in &case.requests {
        requests[request[0] as usize].1 = request[1..].to_vec();
    }
    let request = fields(&[
        (false, payload),
        (false, blobs),
        fixed(&header.parent_beacon_root),
        (false, fields(&requests)),
    ]);
    let headers = [parent];
    let witness = fields(&[
        (false, items(&witness.nodes)),
        (false, items(&witness.codes)),
        (false, items(&headers)),
    ]);
    let mut out = 0x1501u16.to_be_bytes().to_vec();
    out.extend(fields(&[(false, request), (false, witness), number(1)]));
    out
}

/// Whether the guest says that the block in a message is valid, and what stands for the
/// message without its witness.
fn ask(config: &Config, message: &[u8]) -> (bool, Vec<u8>) {
    let answer = run_guest(|id| (id == 1).then(|| config.clone()), message);
    (answer[32] == 1, answer[..32].to_vec())
}

fn check_guest(found: &mut Found, round: &Round, witness: &Witness, dice: &mut Dice, place: &str) {
    let config = &round.network.config;
    let right = message(
        &round.case,
        &round.network.rules,
        round.head.header.encode(round.network.before.fork),
        witness,
    );
    let (is_valid, root) = ask(config, &right);
    if !is_valid {
        // Requests of any length have no place in a message.
        *found.counts.entry("messages: no".into()).or_default() += 1;
        return;
    }
    *found.counts.entry("messages: right".into()).or_default() += 1;
    for _ in 0..40 {
        let mut other = right.clone();
        // Most of it is the witness, so half of the changes are near the start.
        let end = if dice.one_in(2) { 1200 } else { other.len() };
        let place_of = |dice: &mut Dice| dice.below(end.min(right.len()) as u64) as usize;
        for _ in 0..1 + dice.below(2) {
            let at = place_of(dice).min(other.len() - 1);
            match dice.below(6) {
                0 => other.truncate(at + 1),
                1 => other.insert(at, dice.any() as u8),
                2 => {
                    other.remove(at);
                    other.push(0);
                }
                3 => other[at] = 0xff,
                _ => other[at] ^= 1 << dice.below(8),
            }
        }
        let start = Instant::now();
        let (is_valid, other_root) = ask(config, &other);
        found.took(start.elapsed(), "messages", place);
        let what = if is_valid { "valid" } else { "not valid" };
        *found.counts.entry(format!("messages: {what}")).or_default() += 1;
        // Only the witness can be another one.
        assert!(!is_valid || other_root == root, "{place}: another block");
    }
}

/// `SEED COUNT [FORK [FIRST]]`
pub fn run(words: &[String]) {
    let number = |i: usize| words[i].parse::<u64>().expect("a number");
    let (seed, count) = (number(0), number(1));
    let start = if words.len() > 3 { number(3) } else { 0 };
    let mut found = Found::default();
    for index in start..start + count {
        let mut dice = Dice::new(seed * 1_000_003 + index);
        let wanted = words.get(2).map(String::as_str);
        let Some(round) = Round::new(&mut dice, wanted, false) else {
            continue;
        };
        let fork = round.network.rules.fork;
        let place = format!("{} {seed} {index}", round.name);
        let block = round.case.encode(&round.network.rules);
        let witness = round.head.clone().witness(&round.network.config, &block);
        let witness = witness.expect("a witness");
        for part in 0..12 {
            let place = format!("{place} {part}");
            check_block(&mut found, &round, &mut dice, &place);
            check_state(&mut found, &round, &witness, &mut dice, &place);
            if fork >= Fork::Amsterdam {
                check_list(&mut found, &round, &mut dice, &place);
            }
        }
        if fork == Fork::Amsterdam {
            check_guest(&mut found, &round, &witness, &mut dice, &place);
        }
    }
    for (what, count) in &found.counts {
        println!("{count:8} {what}");
    }
    let (time, place) = &found.longest;
    println!("the longest took {} ms: {place}", time.as_millis());
}
