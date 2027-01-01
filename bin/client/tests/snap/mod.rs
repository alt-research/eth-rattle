// Parts of states that go from one client to another. The test is such a client itself
// here, and asks what others ask, also what makes no sense. Many of the cases are those
// of the tests that geth has for this.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use p2p::eth::{Hello, read_enode};
use p2p::snap::{self, AccountRequest, Entries, NodeRequest, SlotRequest};
use p2p::{FRAME_START, Key, Opening, Random};
use rlp::Reader;
use trie::{EMPTY_ROOT, check_range, read_path, write_path};

use super::*;

mod hostile;

type Hash = [u8; 32];

const ZERO: Hash = [0; 32];
const LAST: Hash = [0xff; 32];
/// The contract that each block calls at its end, for requests by validators. Here each
/// call writes 100 new slots, and creates a contract with two slots and its own code.
const CALLED: &str = "0x00000961ef480eb55e80d19ad83579a64c007002";
const CALLED_CODE: &str = "0x60645b804360081b17439055600190038060025770436001554360025543\
     60005260206000f36000526011600f6000f05000";

/// A file with a first block in which that contract is.
fn genesis(name: &str) -> GenesisFile {
    let text = std::fs::read_to_string(GENESIS).unwrap();
    let start = text.find(CALLED).unwrap();
    let code = start + text[start..].find("\"code\": \"").unwrap() + 9;
    let end = code + text[code..].find('"').unwrap();
    let text = format!("{}{CALLED_CODE}{}", &text[..code], &text[end..]);
    GenesisFile::new(name, &text)
}

/// Attributes of a block in which new accounts get something.
fn many(slot: u64, accounts: u64) -> String {
    let mut withdrawals = String::new();
    for i in 0..accounts {
        let index = slot * accounts + i;
        let address = &keccak256(&index.to_be_bytes())[..20];
        withdrawals.push_str(&format!(
            "{{\"index\":\"{index:#x}\",\"validatorIndex\":\"0x7\",\"address\":\"{}\",\
             \"amount\":\"{:#x}\"}},",
            to_hex(address),
            1 + index % 1000
        ));
    }
    withdrawals.pop();
    let text = attributes(slot);
    let (before, _) = text.split_once("\"withdrawals\":").unwrap();
    format!("{before}\"withdrawals\":[{withdrawals}]}}")
}

/// Has a client make blocks after its head, and returns the last one.
fn grow(client: &Client, slots: std::ops::RangeInclusive<u64>, accounts: u64) -> Json {
    let head = client.user("eth_getBlockByNumber", "[\"latest\",false]");
    let mut parent = String::from(at(&head, &["result", "hash"]).text().unwrap());
    let mut last = Json::Null;
    for slot in slots {
        let chosen = client.choose(&parent, &many(slot, accounts));
        let id = at(&chosen, &["result", "payloadId"]).text().unwrap();
        let made = client.engine("engine_getPayloadV6", &format!("[\"{id}\"]"));
        last = at(&made, &["result"]).clone();
        assert_eq!(status(&client.insert(&last)), "VALID");
        parent = hash_of(&last);
    }
    client.choose(&parent, "null");
    last
}

fn hash(text: &str) -> Hash {
    hex(text).unwrap().try_into().unwrap()
}

/// The root of the state after a block.
fn state_root(client: &Client, block: &str) -> Hash {
    let block = client.user("eth_getBlockByNumber", &format!("[\"{block}\",false]"));
    hash(at(&block, &["result", "stateRoot"]).text().unwrap())
}

fn hello(protocols: &[(&str, u64)], key: &[u8]) -> Vec<u8> {
    let mut names = Vec::new();
    for (name, version) in protocols {
        let mut one = Vec::new();
        put_bytes(&mut one, name.as_bytes());
        put_u64(&mut one, *version);
        put_list(&mut names, &one);
    }
    let mut fields = Vec::new();
    put_u64(&mut fields, 5);
    put_bytes(&mut fields, b"a test");
    put_list(&mut fields, &names);
    put_u64(&mut fields, 0);
    put_bytes(&mut fields, key);
    let mut out = Vec::new();
    put_list(&mut out, &fields);
    out
}

/// The other side of a connection to a client.
struct Other {
    stream: TcpStream,
    sender: p2p::Sender,
    receiver: p2p::Receiver,
    /// Where the numbers of `snap` start.
    start: u64,
    next: u64,
}

impl Other {
    /// Connects with these protocols.
    fn call(client: &Client, protocols: &[(&str, u64)], start: u64) -> Other {
        Other::call_by_name(&enode(client), protocols, start).0
    }

    /// The same for a client with this name. Returns its status too.
    fn call_by_name(name: &str, protocols: &[(&str, u64)], start: u64) -> (Other, Vec<u8>) {
        Other::try_to_call(name, protocols, start).unwrap()
    }

    /// Returns nothing if the client has enough others.
    fn try_to_call(name: &str, protocols: &[(&str, u64)], start: u64) -> Option<(Other, Vec<u8>)> {
        static SEED: AtomicU16 = AtomicU16::new(1);
        let mut random = Random::new([SEED.fetch_add(1, Ordering::Relaxed) as u8; 32]);
        let own = Key::fresh(&mut random);
        Other::try_to_call_as(&own, name, protocols, start)
    }

    fn try_to_call_as(
        own: &Key,
        name: &str,
        protocols: &[(&str, u64)],
        start: u64,
    ) -> Option<(Other, Vec<u8>)> {
        let mut random = Random::new(keccak256(&own.public));
        let (key, address, _) = read_enode(name).unwrap();
        let mut stream = TcpStream::connect(address).unwrap();
        let patience = Some(Duration::from_secs(20));
        stream.set_read_timeout(patience).unwrap();
        let opening = Opening::new(own, &key, &mut random).unwrap();
        stream.write_all(&opening.message).unwrap();
        let mut answer = vec![0; 2];
        stream.read_exact(&mut answer).unwrap();
        let size = u16::from_be_bytes([answer[0], answer[1]]) as usize;
        answer.resize(2 + size, 0);
        stream.read_exact(&mut answer[2..]).unwrap();
        let session = opening.finish(own, &answer, &mut random).unwrap();
        let mut other = Other {
            stream,
            sender: session.sender,
            receiver: session.receiver,
            start,
            next: 1,
        };

        other.send(0, &hello(protocols, &own.public));
        let (kind, payload) = other.receive().unwrap();
        assert_eq!(kind, 0);
        let hello = Hello::decode(&payload).unwrap();
        // One that looks for a state only has the first version of `snap`.
        for protocol in [("eth", 71), ("snap", 1)] {
            let is_there = |(name, version): &(String, u64)| (&name[..], *version) == protocol;
            assert!(hello.protocols.iter().any(is_there), "{protocol:?}");
        }
        other.receiver.most = p2p::MOST_MESSAGE;
        other.sender.is_compressed = true;
        other.receiver.is_compressed = true;
        // It has the same status, but for the version.
        let (kind, payload) = other.receive()?;
        if kind == p2p::eth::DISCONNECT {
            assert_eq!(p2p::eth::read_reason(&payload), 4);
            return None;
        }
        assert_eq!(kind, 16);
        other.send(16, &payload);
        Some((other, payload))
    }

    fn send(&mut self, number: u64, payload: &[u8]) {
        let frame = self.sender.seal(number, payload);
        self.stream.write_all(&frame).unwrap();
    }

    /// The next message, if the connection lasts.
    fn receive(&mut self) -> Option<(u64, Vec<u8>)> {
        let mut start = [0u8; FRAME_START];
        self.stream.read_exact(&mut start).ok()?;
        let (size, rest) = self.receiver.open_start(&start).unwrap();
        let mut frame = vec![0; rest];
        self.stream.read_exact(&mut frame).ok()?;
        self.receiver.open_rest(size, &frame)
    }

    /// Sends a question, and returns the answer, which has the next number.
    fn ask(&mut self, kind: u64, payload: impl Fn(u64) -> Vec<u8>) -> Vec<u8> {
        self.try_to_ask(kind, payload).unwrap()
    }

    fn try_to_ask(&mut self, kind: u64, payload: impl Fn(u64) -> Vec<u8>) -> Option<Vec<u8>> {
        let number = self.start + kind - snap::GET_ACCOUNTS;
        self.next += 1;
        self.send(number, &payload(self.next));
        loop {
            match self.receive()? {
                (1, _) => return None,
                (2, _) => self.send(3, &[0xc0]),
                (found, answer) if found == number + 1 => {
                    assert_eq!(p2p::eth::answer_id(&answer), Ok(self.next));
                    return Some(answer);
                }
                _ => (),
            }
        }
    }

    fn accounts(&mut self, request: &AccountRequest) -> (Entries, Vec<Vec<u8>>) {
        let answer = self.ask(snap::GET_ACCOUNTS, |id| request.encode(id));
        snap::read_accounts(&answer).unwrap()
    }

    fn slots(&mut self, request: &SlotRequest) -> (Vec<Entries>, Vec<Vec<u8>>) {
        let answer = self.ask(snap::GET_SLOTS, |id| request.encode(id));
        snap::read_slots(&answer).unwrap()
    }

    fn codes(&mut self, hashes: &[Hash], most: u64) -> Vec<Vec<u8>> {
        let answer = self.ask(snap::GET_CODES, |id| snap::ask_by_hash(id, hashes, most));
        snap::read_answer_strings(&answer).unwrap()
    }

    fn nodes(&mut self, request: &NodeRequest) -> Vec<Vec<u8>> {
        let answer = self.ask(snap::GET_NODES, |id| request.encode(id));
        snap::read_answer_strings(&answer).unwrap()
    }
}

/// Entries with whole accounts, as they are in the trie.
fn in_trie(entries: &Entries, is_account: bool) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut out = Vec::new();
    for (key, value) in entries {
        let value = if is_account {
            node::whole(value).unwrap()
        } else {
            value.clone()
        };
        out.push((key.to_vec(), value));
    }
    out
}

/// The storage root and the code hash of an account, if it has any.
fn parts(account: &[u8]) -> (Option<Hash>, Option<Hash>) {
    let mut fields = rlp::Reader::of_list(account).unwrap();
    fields.u64().unwrap();
    fields.u256().unwrap();
    let mut next = || fields.bytes().unwrap().try_into().ok();
    (next(), next())
}

fn after(hash: &Hash) -> Hash {
    let mut out = *hash;
    for byte in out.iter_mut().rev() {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            break;
        }
    }
    out
}

#[test]
fn gives_parts_of_its_states() {
    let genesis = genesis("parts");
    let client = Client::start_with(folder("parts"), &genesis, &["--listen", "127.0.0.1:0"]);
    grow(&client, 1..=40, 30);
    let root = state_root(&client, "latest");
    // The numbers of the messages depend on the version of `eth`.
    let mut other = Other::call(&client, &[("eth", 69), ("snap", 1), ("wit", 1)], 34);
    let mut newer = Other::call(&client, &[("eth", 68), ("eth", 71), ("snap", 1)], 36);

    // All accounts at once.
    let whole = AccountRequest {
        root,
        start: ZERO,
        end: LAST,
        most: 1 << 20,
    };
    let (all, proof) = other.accounts(&whole);
    assert!(all.len() > 1240, "{}", all.len());
    let checked = check_range(&root, &ZERO, &in_trie(&all, true), &proof).unwrap();
    assert!(!checked.has_more);
    assert_eq!(newer.accounts(&whole).0, all);
    let accounts: BTreeMap<Hash, Vec<u8>> = all.iter().cloned().collect();
    // Those of an older state are fewer.
    let old = state_root(&client, "0x14");
    let (fewer, proof) = other.accounts(&AccountRequest { root: old, ..whole });
    assert!(fewer.len() + 600 <= all.len());
    assert!(check_range(&old, &ZERO, &in_trie(&fewer, true), &proof).is_ok());

    // One part after another.
    let mut start = ZERO;
    let mut parts_of_all = Vec::new();
    loop {
        let request = AccountRequest {
            start,
            most: 4000,
            ..whole
        };
        let (some, proof) = other.accounts(&request);
        let checked = check_range(&root, &start, &in_trie(&some, true), &proof).unwrap();
        let size: usize = some.iter().map(|(_, value)| 32 + value.len()).sum();
        assert!(size < 4200 && (size > 4000 || !checked.has_more));
        start = after(&some.last().unwrap().0);
        parts_of_all.extend(some);
        if !checked.has_more {
            break;
        }
    }
    assert_eq!(parts_of_all, all);

    // Ends and sizes that make little sense.
    let third = all[3].0;
    for (start, end, most, count) in [
        (ZERO, LAST, 0, 1),
        (ZERO, LAST, 1, 1),
        (ZERO, ZERO, 4000, 1),
        (ZERO, third, 4000, 4),
        (third, third, 4000, 1),
        (after(&third), third, 4000, 1),
        (third, ZERO, 4000, 1),
        (LAST, LAST, 4000, 0),
        (LAST, ZERO, 4000, 0),
        (after(&all[all.len() - 1].0), LAST, 4000, 0),
        (ZERO, LAST, u64::MAX, all.len()),
    ] {
        let request = AccountRequest {
            root,
            start,
            end,
            most,
        };
        let (some, proof) = other.accounts(&request);
        assert_eq!(some.len(), count);
        // Also if there is nothing, this is proved.
        let checked = check_range(&root, &start, &in_trie(&some, true), &proof).unwrap();
        assert_eq!(checked.has_more, count > 0 && count < all.len());
    }

    // The contract that has been called has the most slots.
    let called = keccak256(&hex(CALLED).unwrap());
    let (storage, code) = parts(&accounts[&called]);
    let (storage, code) = (storage.unwrap(), code.unwrap());
    for root in [ZERO, [1; 32], EMPTY_ROOT, storage] {
        let found = other.accounts(&AccountRequest { root, ..whole });
        assert_eq!(found, (Vec::new(), Vec::new()));
    }

    // Slots.
    let one = SlotRequest {
        root,
        accounts: vec![called],
        start: ZERO,
        end: LAST,
        most: 1 << 20,
    };
    let (slots, proof) = other.slots(&one);
    assert_eq!((slots.len(), proof.len()), (1, 0));
    assert_eq!(slots[0].len(), 4001);
    assert!(check_range(&storage, &ZERO, &in_trie(&slots[0], false), &[]).is_ok());
    let mut start = ZERO;
    let mut found = Vec::new();
    loop {
        let request = SlotRequest {
            start,
            most: 20_000,
            ..one.clone()
        };
        let (some, proof) = other.slots(&request);
        assert_eq!(some.len(), 1);
        let checked = check_range(&storage, &start, &in_trie(&some[0], false), &proof).unwrap();
        found.extend(some[0].clone());
        if !checked.has_more {
            break;
        }
        start = after(&some[0].last().unwrap().0);
    }
    assert_eq!(found, slots[0]);
    let nothing = SlotRequest {
        start: LAST,
        ..one.clone()
    };
    let (some, proof) = other.slots(&nothing);
    assert!(some.is_empty());
    assert!(!check_range(&storage, &LAST, &[], &proof).unwrap().has_more);

    // Those of many accounts. The last of them is cut, which its proof shows.
    let mut with_storage = Vec::new();
    for (account, body) in &accounts {
        if let (Some(storage), _) = parts(body) {
            with_storage.push((*account, storage));
        }
    }
    assert!(with_storage.len() > 40);
    with_storage.sort_by_key(|(account, _)| *account == called);
    let many = SlotRequest {
        accounts: with_storage.iter().map(|(account, _)| *account).collect(),
        most: 60_000,
        ..one.clone()
    };
    let (some, proof) = other.slots(&many);
    assert_eq!(some.len(), with_storage.len());
    for (i, (_, storage)) in with_storage.iter().enumerate() {
        let is_last = i + 1 == some.len();
        let proof = if is_last { &proof[..] } else { &[] };
        let checked = check_range(storage, &ZERO, &in_trie(&some[i], false), proof).unwrap();
        assert_eq!(checked.has_more, is_last);
    }
    let least = SlotRequest {
        most: 0,
        ..many.clone()
    };
    let (some, proof) = other.slots(&least);
    assert_eq!((some.len(), some[0].len()), (1, 1));
    assert!(!proof.is_empty());
    for (root, account) in [([1; 32], called), (root, [1; 32])] {
        let request = SlotRequest {
            root,
            accounts: vec![account],
            ..one.clone()
        };
        assert_eq!(other.slots(&request), (Vec::new(), Vec::new()));
    }

    // Codes, of which each new contract has its own.
    let mut hashes = Vec::new();
    for body in accounts.values() {
        hashes.extend(parts(body).1);
    }
    let codes = other.codes(&hashes, 1 << 20);
    assert!(codes.len() == hashes.len() && codes.len() > 40);
    for (code, hash) in codes.iter().zip(&hashes) {
        assert_eq!(keccak256(code), *hash);
    }
    assert_eq!(other.codes(&hashes, 0).len(), 1);
    let empty = keccak256(&[]);
    let found = other.codes(&[[1; 32], code, root, storage, empty, code], 1 << 20);
    let code = hex(CALLED_CODE).unwrap();
    assert_eq!(found, [code.clone(), Vec::new(), code]);
    assert!(other.codes(&[], 1 << 20).is_empty());

    // Nodes by the ways to them.
    let request = |groups: Vec<Vec<Vec<u8>>>, most| NodeRequest { root, groups, most };
    let top = vec![write_path(&[])];
    let of_called = vec![called.to_vec(), write_path(&[]), write_path(&[3])];
    let missing = vec![write_path(&[1; 40])];
    let stranger = vec![vec![1; 32], write_path(&[])];
    let strange = vec![vec![0xff; 70]];
    let groups = vec![top.clone(), of_called, missing, stranger, strange, top];
    let found = other.nodes(&request(groups.clone(), 1 << 20));
    assert_eq!(found.len(), 6);
    assert_eq!(keccak256(&found[0]), root);
    assert_eq!(keccak256(&found[1]), storage);
    assert!(found[2].len() > 32);
    assert!(found[3].is_empty() && found[4].is_empty());
    assert_eq!(found[5], found[0]);
    assert_eq!(read_path(&[0x00]), Some(Vec::new()));
    assert_eq!(other.nodes(&request(groups, 1)).len(), 1);
    let unknown = NodeRequest {
        root: [1; 32],
        groups: vec![vec![write_path(&[])]],
        most: 1 << 20,
    };
    assert!(other.nodes(&unknown).is_empty());

    // No group without a way, and no message that doesn't exist. This ends a connection.
    let empty = request(vec![Vec::new()], 1 << 20);
    let refused = other.try_to_ask(snap::GET_NODES, |id| empty.encode(id));
    assert_eq!(refused, None);
    let refused = newer.try_to_ask(snap::GET_LISTS, |id| snap::ask_by_hash(id, &[root], 1));
    assert_eq!(refused, None);
    let mut without = Other::call(&client, &[("eth", 70)], 34);
    let refused = without.try_to_ask(snap::GET_ACCOUNTS, |id| whole.encode(id));
    assert_eq!(refused, None);
    let mut again = Other::call(&client, &[("eth", 70), ("snap", 1)], 34);
    assert_eq!(again.accounts(&whole).0, all);
}

/// Version 2 has the access lists of blocks in the place of the tries' nodes.
#[test]
fn gives_access_lists() {
    let genesis = genesis("lists");
    let options = ["--listen", "127.0.0.1:0"];
    let client = Client::start_with(folder("snap-lists"), &genesis, &options);
    grow(&client, 1..=5, 10);
    let mut other = Other::call(&client, &[("snap", 2), ("snap", 1), ("eth", 70)], 34);
    let mut newer = Other::call(&client, &[("eth", 71), ("snap", 2), ("snap", 3)], 36);

    let mut blocks = Vec::new();
    let mut expected = Vec::new();
    for number in 1..=5 {
        let found = client.user("eth_getBlockByNumber", &format!("[\"{number:#x}\",false]"));
        let block = at(&found, &["result"]);
        blocks.push(hash(at(block, &["hash"]).text().unwrap()));
        expected.push(hash(at(block, &["blockAccessListHash"]).text().unwrap()));
    }
    let lists = |other: &mut Other, hashes: &[Hash], most: u64| {
        let answer = other.ask(snap::GET_LISTS, |id| snap::ask_by_hash(id, hashes, most));
        p2p::eth::read_answer(&answer).unwrap()
    };
    // Each is in its place. One that isn't known is an empty string.
    let mixed = [blocks[4], [1; 32], blocks[0]];
    for other in [&mut other, &mut newer] {
        let found = lists(other, &blocks, 1 << 20);
        let hashes: Vec<Hash> = found.iter().map(|list| keccak256(list)).collect();
        assert_eq!(hashes, expected);
        let some = lists(other, &mixed, 1 << 20);
        assert_eq!(some, [found[4].clone(), vec![0x80], found[0].clone()]);
        assert_eq!(lists(other, &mixed, 0).len(), 1);
        assert!(lists(other, &[], 1 << 20).is_empty());
    }

    // The rest is the same as in version 1, but without the nodes.
    let root = state_root(&client, "latest");
    let request = AccountRequest {
        root,
        start: ZERO,
        end: LAST,
        most: 1 << 20,
    };
    let (accounts, proof) = newer.accounts(&request);
    assert!(check_range(&root, &ZERO, &in_trie(&accounts, true), &proof).is_ok());
    let request = NodeRequest {
        root,
        groups: vec![vec![write_path(&[])]],
        most: 1 << 20,
    };
    for mut other in [other, newer] {
        let refused = other.try_to_ask(snap::GET_NODES, |id| request.encode(id));
        assert_eq!(refused, None);
    }
}

// Getting a state.

/// Another node for a client, which passes its questions on to a client that answers
/// them. `change` gets the kind of each question, the question, how many there have been,
/// and the answer, which it can change or hold back. Without an answer the connection
/// ends.
struct Between {
    name: String,
    count: Arc<AtomicUsize>,
}

type Change = dyn Fn(u64, &[u8], usize, Vec<u8>) -> Option<Vec<u8>> + Send + Sync;

const GET_BODIES: u64 = p2p::eth::GET_BODIES;

impl Between {
    fn start(server: &Client, change: Box<Change>) -> Between {
        static SEED: AtomicU16 = AtomicU16::new(1);
        let mut seed = [0xaa; 32];
        seed[0] = SEED.fetch_add(1, Ordering::Relaxed) as u8;
        let mut random = Random::new(seed);
        let key = Key::fresh(&mut random);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let name = format!("enode://{}@{address}", &to_hex(&key.public)[2..]);
        let server = enode(server);
        let count = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&count);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                // It ends when either side has had enough.
                let _ = pass_on(
                    &server,
                    stream.unwrap(),
                    &key,
                    &mut random,
                    &change,
                    &counter,
                );
            }
        });
        Between { name, count }
    }
}

fn pass_on(
    server: &str,
    mut stream: TcpStream,
    key: &Key,
    random: &mut Random,
    change: &Change,
    count: &AtomicUsize,
) -> Option<()> {
    let mut message = vec![0; 2];
    stream.read_exact(&mut message).ok()?;
    let size = u16::from_be_bytes([message[0], message[1]]) as usize;
    message.resize(2 + size, 0);
    stream.read_exact(&mut message[2..]).ok()?;
    let (_, answer, session) = p2p::accept(key, &message, random)?;
    stream.write_all(&answer).ok()?;
    let protocols = [("eth", 71), ("snap", 1)];
    let (mut other, status) = Other::call_by_name(server, &protocols, 36);
    let mut client = Other {
        stream,
        sender: session.sender,
        receiver: session.receiver,
        start: 36,
        next: 1,
    };
    client.send(0, &hello(&protocols, &key.public));
    let (_, theirs) = client.receive()?;
    // A client that looks for a state says that it needs the first version.
    let theirs = Hello::decode(&theirs).unwrap();
    assert!(!theirs.protocols.contains(&(String::from("snap"), 2)));
    client.receiver.most = p2p::MOST_MESSAGE;
    client.sender.is_compressed = true;
    client.receiver.is_compressed = true;
    client.send(16, &status);
    loop {
        let (number, question) = client.receive()?;
        let kind = match number {
            1 => return None,
            2 => {
                client.send(3, &[0xc0]);
                continue;
            }
            p2p::eth::GET_HEADERS | GET_BODIES => number,
            36 | 38 | 40 | 42 => number - 36 + snap::GET_ACCOUNTS,
            _ => continue,
        };
        other.send(number, &question);
        let answer = loop {
            match other.receive()? {
                (1, _) => return None,
                (2, _) => other.send(3, &[0xc0]),
                (found, answer) if found == number + 1 => break answer,
                _ => (),
            }
        };
        let before = count.fetch_add(1, Ordering::SeqCst);
        let answer = change(kind, &question, before, answer)?;
        let frame = client.sender.seal(number + 1, &answer);
        client.stream.write_all(&frame).ok()?;
    }
}

/// Starts a client that gets its state from these others.
fn start_new(folder: &Path, genesis: &str, peers: &[&str]) -> Client {
    let peers = peers.join(",");
    let options = [
        "--sync",
        "snap",
        "--listen",
        "127.0.0.1:0",
        "--peers",
        &peers,
    ];
    Client::start_with(folder.to_path_buf(), genesis, &options)
}

fn is_at(client: &Client, block: &Json) -> bool {
    let chosen = client.choose(&hash_of(block), "null");
    status(at(&chosen, &["result", "payloadStatus"])) == "VALID"
}

/// Checks that two clients have the same state after the newest block.
fn compare(one: &Client, other: &Client, blocks: u64, accounts: u64) {
    let same = |method: &str, parameters: &str| {
        let answer = write(&one.user(method, parameters));
        assert_eq!(answer, write(&other.user(method, parameters)), "{method}");
        assert!(!answer.contains("error"), "{answer}");
        answer
    };
    same("eth_getBlockByNumber", "[\"latest\",true]");
    for i in (accounts..(blocks + 1) * accounts).step_by(997) {
        let address = to_hex(&keccak256(&i.to_be_bytes())[..20]);
        let balance = same("eth_getBalance", &format!("[\"{address}\",\"latest\"]"));
        assert!(!balance.contains("\"0x0\""));
    }
    for block in 1..=blocks {
        let slot = (block << 8) + 1 + block % 100;
        let value = same(
            "eth_getStorageAt",
            &format!("[\"{CALLED}\",\"{slot:#066x}\",\"latest\"]"),
        );
        assert!(value.contains(&format!("{block:064x}")), "{value}");
    }
    same("eth_getCode", &format!("[\"{CALLED}\",\"latest\"]"));
}

/// The whole way: one client has the chain, and a new one gets the state after one of its
/// last blocks, runs the others, and goes on from there.
#[test]
fn gets_a_state_from_others() {
    let genesis = genesis("whole");
    let options = ["--listen", "127.0.0.1:0"];
    let maker = Client::start_with(folder("snap-maker"), &genesis, &options);
    let last = grow(&maker, 1..=200, 100);
    let place = folder("new");
    let mut client = start_new(&place, &genesis, &[&enode(&maker)]);
    assert_eq!(status(&client.insert(&last)), "SYNCING");
    wait_until("it doesn't get the state", &|| is_at(&client, &last));
    assert_eq!(client.text("eth_blockNumber", "[]"), "0xc8");
    // Even a sync shorter than one log interval leaves its final numbers.
    assert_eq!(gauge(&client, "snap_phase"), 0);
    assert_eq!(gauge_text(&client, "snap_account_progress_ratio"), "1.00");
    assert!(gauge(&client, "snap_accounts") > 0);
    assert!(gauge(&client, "snap_storage_slots") > 0);
    assert!(gauge(&client, "snap_last_progress_timestamp_seconds") > 0);
    compare(&maker, &client, 200, 100);

    // It has all blocks, but has run only those after the one with the state.
    let receipts = |client: &Client, block: u64| {
        write(&client.user("eth_getBlockReceipts", &format!("[\"{block:#x}\"]")))
    };
    // The last one has come from the consensus client, so the other one has been asked for
    // the one before it, and the state is that of block 199 - 64.
    for block in [1, 100, 135, 136, 200] {
        let body = |client: &Client| {
            let parameters = format!("[\"{block:#x}\",true]");
            write(&client.user("eth_getBlockByNumber", &parameters))
        };
        assert_eq!(body(&maker), body(&client));
        let is_same = receipts(&maker, block) == receipts(&client, block);
        assert_eq!(is_same, block > 135, "{block}");
    }
    let balance = |block: u64| {
        let answer = client.user("eth_getBalance", &format!("[\"{CALLED}\",\"{block:#x}\"]"));
        answer.get("result").is_some()
    };
    assert!(balance(135) && balance(200) && !balance(134) && !balance(0));
    let able = client.user("eth_capabilities", "[]");
    for (name, oldest) in [("state", "0x87"), ("receipts", "0x88"), ("blocks", "0x0")] {
        assert_eq!(
            at(&able, &["result", name, "oldestBlock"]).text(),
            Some(oldest)
        );
    }

    // New blocks, its own and those of the other.
    let last = grow(&maker, 201..=203, 100);
    assert_eq!(status(&client.insert(&last)), "SYNCING");
    wait_until("it doesn't follow", &|| is_at(&client, &last));
    let last = grow(&client, 204..=210, 100);
    assert_eq!(status(&maker.insert(&last)), "SYNCING");
    wait_until("the other doesn't follow", &|| is_at(&maker, &last));
    compare(&maker, &client, 210, 100);

    // It starts again from the disk, where that state is, also without the option.
    for options in [&["--sync", "snap"][..], &[]] {
        client.stop();
        let peers = enode(&maker);
        let mut all = vec!["--listen", "127.0.0.1:0", "--peers", &peers];
        all.extend(options);
        let new = Client::start_with(place.clone(), &genesis, &all);
        // The old one would remove the folder.
        std::mem::forget(std::mem::replace(&mut client, new));
        assert_eq!(client.text("eth_blockNumber", "[]"), "0xd2");
        assert_eq!(gauge(&client, "snap_accounts"), 0);
        compare(&maker, &client, 210, 100);
    }

    // From this one others can get a state too, or all blocks.
    let newest = start_new(&folder("newest"), &genesis, &[&enode(&client)]);
    let peers = enode(&client);
    let full = Client::start_with(folder("full"), &genesis, &["--peers", &peers]);
    for other in [&newest, &full] {
        assert_eq!(status(&other.insert(&last)), "SYNCING");
        wait_until("it doesn't get all from the new one", &|| {
            is_at(other, &last)
        });
        compare(&maker, other, 210, 100);
    }
    assert!(receipts(&full, 100) == receipts(&maker, 100));
    assert!(receipts(&newest, 100) != receipts(&maker, 100));
}

/// A new one can do without most of the blocks before that state.
#[test]
fn leaves_out_old_blocks() {
    let genesis = genesis("history");
    let options = ["--listen", "127.0.0.1:0"];
    let maker = Client::start_with(folder("history-maker"), &genesis, &options);
    let last = grow(&maker, 1..=400, 5);
    let peers = enode(&maker);
    let options = ["--peers", &peers, "--sync", "snap", "--history", "256"];
    let place = folder("history-new");
    let mut client = Client::start_with(place.clone(), &genesis, &options);
    for is_again in [false, true] {
        if is_again {
            client.stop();
            let new = Client::start_with(place.clone(), &genesis, &options);
            std::mem::forget(std::mem::replace(&mut client, new));
        } else {
            assert_eq!(status(&client.insert(&last)), "SYNCING");
        }
        wait_until("it doesn't get the state", &|| is_at(&client, &last));
        assert_eq!(client.text("eth_blockNumber", "[]"), "0x190");
        compare(&maker, &client, 400, 5);
        // The state is that of block 399 - 64.
        let oldest = 399 - 64 - 256;
        for (block, is_here) in [(0, true), (1, false), (oldest - 1, false), (oldest, true)] {
            let parameters = format!("[\"{block:#x}\",false]");
            let answer = client.user("eth_getBlockByNumber", &parameters);
            assert_eq!(*at(&answer, &["result"]) != Json::Null, is_here, "{block}");
        }
        let able = client.user("eth_capabilities", "[]");
        let found = at(&able, &["result", "blocks", "oldestBlock"]).text();
        assert_eq!(found, Some(&format!("{oldest:#x}")[..]));
    }
}

/// A short chain is run from its start.
#[test]
fn runs_a_short_chain() {
    let genesis = genesis("short");
    let options = ["--listen", "127.0.0.1:0"];
    let maker = Client::start_with(folder("short-maker"), &genesis, &options);
    let last = grow(&maker, 1..=64, 5);
    let client = start_new(&folder("short-new"), &genesis, &[&enode(&maker)]);
    client.insert(&last);
    wait_until("it doesn't run the blocks", &|| is_at(&client, &last));
    compare(&maker, &client, 64, 5);
    let receipts = |client: &Client| write(&client.user("eth_getBlockReceipts", "[\"0x1\"]"));
    assert_eq!(receipts(&maker), receipts(&client));
}

/// The fields of a message, from the second on, each in its encoding.
fn fields(message: &[u8]) -> Vec<Vec<u8>> {
    let mut reader = rlp::Reader::of_list(message).unwrap();
    let mut out = Vec::new();
    while !reader.is_empty() {
        out.push(reader.raw().unwrap().to_vec());
    }
    out.remove(0);
    out
}

/// An answer that is wrong in one of many ways, or the right one if there is nothing to
/// change.
fn falsify(kind: u64, count: usize, answer: &[u8]) -> Vec<u8> {
    let id = p2p::eth::answer_id(answer).unwrap();
    match kind {
        snap::GET_ACCOUNTS | snap::GET_SLOTS => {
            let is_account = kind == snap::GET_ACCOUNTS;
            let (mut all, mut proof) = if is_account {
                let (accounts, proof) = snap::read_accounts(answer).unwrap();
                (vec![accounts], proof)
            } else {
                snap::read_slots(answer).unwrap()
            };
            let last = all.len() - 1;
            let entries = &mut all[last];
            let middle = entries.len() / 2;
            match count % 8 {
                0 if middle > 0 => drop(entries.remove(middle)),
                1 if middle > 0 => {
                    let size = entries[middle].1.len();
                    entries[middle].1[size - 1] ^= 1;
                }
                2 if middle > 0 => entries.swap(0, middle),
                3 => entries.clear(),
                4 => proof.clear(),
                5 if middle > 0 => {
                    let mut new = entries[middle].clone();
                    new.0[31] ^= 1;
                    entries.push(new);
                    entries.sort();
                }
                6 if !proof.is_empty() => drop(proof.pop()),
                7 => proof = vec![vec![0xff; 100]; 2000],
                _ => return vec![0xc2, 0x01, 0xb8],
            }
            if is_account {
                snap::answer_accounts(id, &all[0], &proof)
            } else {
                snap::answer_slots(id, &all, &proof)
            }
        }
        snap::GET_CODES | snap::GET_NODES => {
            let mut pieces = snap::read_answer_strings(answer).unwrap();
            match (pieces.first_mut(), count % 2) {
                (Some(first), 0) if !first.is_empty() => first[0] ^= 1,
                _ => pieces.push(vec![1, 2, 3]),
            }
            snap::answer_strings(id, &pieces)
        }
        _ => answer.to_vec(),
    }
}

/// One of two others always lies.
#[test]
fn takes_nothing_wrong() {
    let genesis = genesis("lies");
    let options = ["--listen", "127.0.0.1:0"];
    let maker = Client::start_with(folder("lies-maker"), &genesis, &options);
    let last = grow(&maker, 1..=130, 50);
    let mut all = Vec::new();
    // Each client only sees the first lies before it has had enough.
    for first in 0..8 {
        let lie = move |kind: u64, _: &[u8], count: usize, answer: Vec<u8>| {
            Some(falsify(kind, first + count, &answer))
        };
        let liar = Between::start(&maker, Box::new(lie));
        let only = start_new(
            &folder(&format!("lies-only-{first}")),
            &genesis,
            &[&liar.name],
        );
        let peers = [&liar.name[..], &enode(&maker)];
        let both = start_new(&folder(&format!("lies-both-{first}")), &genesis, &peers);
        for client in [&only, &both] {
            assert_eq!(status(&client.insert(&last)), "SYNCING");
        }
        all.push((liar, only, both));
    }
    for (liar, only, both) in &all {
        wait_until("a liar holds it up", &|| is_at(both, &last));
        compare(&maker, both, 130, 50);
        wait_until("nobody asks the liar", &|| {
            liar.count.load(Ordering::SeqCst) >= 3
        });
        // Alone with the liar, a client has nothing, but it is still there.
        assert!(!is_at(only, &last));
        assert_eq!(only.text("eth_blockNumber", "[]"), "0x0");
    }
}

/// The other one forgets the state when a part of it has come. The new one goes on with
/// a newer one, in which some of that has changed.
#[test]
fn goes_on_with_a_newer_state() {
    let genesis = genesis("newer");
    let options = ["--listen", "127.0.0.1:0"];
    let maker = Client::start_with(folder("newer-maker"), &genesis, &options);
    let mut last = grow(&maker, 1..=200, 40);
    for (i, most) in [1usize, 15, 35].into_iter().enumerate() {
        // The roots that the other one still has come from here.
        let old: Arc<std::sync::Mutex<Option<Vec<u8>>>> = Arc::default();
        let is_grown = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let asked = Arc::new(AtomicUsize::new(0));
        let newer = Arc::new(AtomicUsize::new(0));
        let forget = {
            let (old, asked) = (Arc::clone(&old), Arc::clone(&asked));
            let (is_grown, newer) = (Arc::clone(&is_grown), Arc::clone(&newer));
            move |kind: u64, question: &[u8], _: usize, answer: Vec<u8>| {
                if ![snap::GET_ACCOUNTS, snap::GET_SLOTS, snap::GET_NODES].contains(&kind) {
                    return Some(answer);
                }
                let root = fields(question).remove(0);
                let is_old = *old.lock().unwrap().get_or_insert(root.clone()) == root;
                if !is_old {
                    newer.fetch_add(1, Ordering::SeqCst);
                    return Some(answer);
                }
                if asked.fetch_add(1, Ordering::SeqCst) < most {
                    return Some(answer);
                }
                while !is_grown.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(5));
                }
                // Both lists are empty, or there is only one.
                let id = p2p::eth::answer_id(&answer).unwrap();
                Some(match kind {
                    snap::GET_ACCOUNTS => snap::answer_accounts(id, &Vec::new(), &[]),
                    snap::GET_SLOTS => snap::answer_slots(id, &[], &[]),
                    _ => snap::answer_strings(id, &[]),
                })
            }
        };
        let between = Between::start(&maker, Box::new(forget));
        let client = start_new(&folder(&format!("newer-{i}")), &genesis, &[&between.name]);
        client.insert(&last);
        assert!(!is_at(&client, &last));
        wait_until("it has the state too early", &|| {
            asked.load(Ordering::SeqCst) > most
        });
        assert_eq!(gauge(&client, "snap_phase"), 1);
        let start = 201 + 130 * i as u64;
        last = grow(&maker, start..=start + 129, 40);
        assert!(!is_at(&client, &last));
        is_grown.store(true, Ordering::SeqCst);
        wait_until("it doesn't go on", &|| is_at(&client, &last));
        assert!(newer.load(Ordering::SeqCst) > 0);
        compare(&maker, &client, start + 129, 40);
    }
}

/// How many blocks are in a folder, with the first one of the chain. A client that was
/// stopped may have left a part of a line at the end.
fn saved_blocks(folder: &Path) -> usize {
    let lines = std::fs::read(folder.join("blocks/index")).unwrap_or_default();
    let mut reader = Reader::new(&lines);
    let mut count = 0;
    while reader.raw().is_ok() {
        count += 1;
    }
    count
}

/// It stops in the middle, again and again, and then starts from the same folder.
#[test]
fn starts_again_after_a_crash() {
    let genesis = genesis("crash");
    let options = ["--listen", "127.0.0.1:0"];
    let maker = Client::start_with(folder("crash-maker"), &genesis, &options);
    let last = grow(&maker, 1..=200, 100);
    let place = folder("crash");
    let (mut rounds, mut bodies) = (0, 0);
    let first = [1, 5, 20, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70];
    // Blocks are kept in order, but the client may ask for later ones first. Then none of
    // them are kept, and there is another round.
    for most in first.into_iter().chain([70; 20]) {
        if rounds >= first.len() && saved_blocks(&place) > 1 {
            break;
        }
        rounds += 1;
        // Nothing more comes after so many answers, or after the first blocks.
        let is_at_blocks = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&is_at_blocks);
        let hold = move |kind: u64, _: &[u8], count: usize, answer: Vec<u8>| {
            if kind == GET_BODIES && counter.fetch_add(1, Ordering::SeqCst) < most % 3 {
                return Some(answer);
            }
            if count < most && kind != GET_BODIES {
                return Some(answer);
            }
            std::thread::sleep(Duration::from_secs(60));
            None
        };
        let between = Between::start(&maker, Box::new(hold));
        let mut client = start_new(&place, &genesis, &[&between.name]);
        client.insert(&last);
        assert!(!is_at(&client, &last));
        wait_until("too little comes", &|| {
            between.count.load(Ordering::SeqCst) > most
                || is_at_blocks.load(Ordering::SeqCst) > most % 3
        });
        std::thread::sleep(Duration::from_millis(50));
        bodies += (is_at_blocks.load(Ordering::SeqCst) > 0) as usize;
        assert_eq!(client.text("eth_blockNumber", "[]"), "0x0");
        client.stop();
        std::mem::forget(client);
    }
    // Some of these were before the blocks came, and some after.
    assert!(bodies > 0 && bodies < rounds, "{bodies}");
    // Without the option, it runs the blocks that it has, and then gets the others.
    let copy = folder("crash-copy");
    let copied = Command::new("cp")
        .args(["-r", place.to_str().unwrap(), copy.to_str().unwrap()])
        .status();
    assert!(copied.unwrap().success());
    // With the same key, only one of them could connect.
    std::fs::remove_file(copy.join("nodekey.hex")).unwrap();
    let name = enode(&maker);
    let full = Client::start_with(copy, &genesis, &["--peers", &name]);
    let number = full.text("eth_blockNumber", "[]");
    let number = u64::from_str_radix(number.trim_start_matches("0x"), 16).unwrap();
    // It may have been stopped while it wrote them.
    assert!(number >= 1 && number <= 128, "{number}");
    // With it, the ranges of accounts that were here don't come again.
    let ranges = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&ranges);
    let count = move |kind: u64, _: &[u8], _: usize, answer: Vec<u8>| {
        counter.fetch_add((kind == snap::GET_ACCOUNTS) as usize, Ordering::SeqCst);
        Some(answer)
    };
    let between = Between::start(&maker, Box::new(count));
    let client = start_new(&place, &genesis, &[&between.name]);
    for client in [&full, &client] {
        client.insert(&last);
        wait_until("it doesn't start again", &|| is_at(client, &last));
        compare(&maker, client, 200, 100);
    }
    assert_eq!(ranges.load(Ordering::SeqCst), 0);
}

/// Has old states removed, and returns what the client says to that.
fn prune(client: &Client) -> String {
    let answer = client.engine("admin_prune", "[]");
    String::from(at(&answer, &["result"]).text().unwrap())
}

/// New files take the place of the old ones while there are new blocks, and have all that
/// is needed for the last states.
#[test]
fn gets_rid_of_old_states() {
    let genesis = genesis("rid");
    let one = Client::start_in(folder("rid-one"), &genesis);
    let mut other = Client::start_in(folder("rid-other"), &genesis);
    let both = |other: &Client, slots: std::ops::RangeInclusive<u64>| {
        for slot in slots {
            let last = grow(&one, slot..=slot, 20);
            assert_eq!(status(&other.insert(&last)), "VALID");
            other.choose(&hash_of(&last), "null");
            // With no finalized block the client saves 128 blocks behind the head,
            // at least 64 blocks apart. Stop at each opportunity so both files
            // reflect the same saves, regardless of when the background threads run.
            let saved = slot.saturating_sub(128);
            if saved != 0 && saved.is_multiple_of(64) {
                for client in [&one, other] {
                    wait_until(&format!("state at block {saved} was not saved"), &|| {
                        gauge(client, "saved_block") == saved
                    });
                }
            }
        }
    };
    let wait_for_file = |other: &Client, name: &str, what: &str| {
        let path = other.folder.join("tries").join(name);
        wait_until(what, &|| path.exists());
    };
    assert_eq!(prune(&other), "Disabled");
    both(&other, 1..=300);
    let size = |other: &Client, name: &str| {
        let path = other.folder.join("tries").join(name);
        std::fs::metadata(path).unwrap().len()
    };
    for round in 1..=4 {
        let (old, new) = (format!("pieces-{}", round - 1), format!("pieces-{round}"));
        assert_eq!(prune(&other), "Starting");
        wait_for_file(&other, &new, "it makes no copy");
        let blocks = std::cmp::min(round + 1, 4) * 300;
        if round < 4 {
            both(&other, blocks - 299..=blocks);
        }
        let old = other.folder.join("tries").join(old);
        wait_until("the old files stay", &|| !old.exists());
        compare(&one, &other, blocks, 20);
        for before in [1, 100, 190] {
            let number = blocks - before;
            let question = format!("[\"{CALLED}\",\"0x1\",\"{number:#x}\"]");
            let answer = write(&one.user("eth_getStorageAt", &question));
            if round < 4 || before < 190 {
                assert!(answer.contains("result"), "{answer}");
                assert_eq!(answer, write(&other.user("eth_getStorageAt", &question)));
            }
        }
        if round == 2 {
            let place = other.folder.clone();
            other.stop();
            let again = Client::start_in(place, &genesis);
            // Dropping the old one would remove the folder.
            std::mem::forget(std::mem::replace(&mut other, again));
            compare(&one, &other, blocks, 20);
        }
    }
    // Both clients have saved through block 1024. Only the last copy has
    // discarded the older checkpoints that a chain change can no longer need.
    let sizes = (size(&one, "pieces-0"), size(&other, "pieces-4"));
    assert!(sizes.1 < sizes.0 * 3 / 5, "{sizes:?}");
}
