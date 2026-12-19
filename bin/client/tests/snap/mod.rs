// Parts of states that go from one client to another. The test is such a client itself
// here, and asks what others ask, also what makes no sense. Many of the cases are those
// of the tests that geth has for this.

use std::collections::BTreeMap;

use p2p::eth::{Hello, read_enode};
use p2p::snap::{self, AccountRequest, Entries, NodeRequest, SlotRequest};
use p2p::{FRAME_START, Key, Opening, Random};
use trie::{EMPTY_ROOT, check_range, read_path, write_path};

use super::*;

type Hash = [u8; 32];

const ZERO: Hash = [0; 32];
const LAST: Hash = [0xff; 32];
/// The contract that each block calls at its end, for requests by validators. Here each
/// call writes 100 new slots, and creates a contract with two slots and its own code.
const CALLED: &str = "0x00000961ef480eb55e80d19ad83579a64c007002";
const CALLED_CODE: &str = "0x60645b804360081b17439055600190038060025770436001554360025543\
     60005260206000f36000526011600f6000f05000";

/// A file with a first block in which that contract is.
fn genesis(name: &str) -> String {
    let text = std::fs::read_to_string(GENESIS).unwrap();
    let start = text.find(CALLED).unwrap();
    let code = start + text[start..].find("\"code\": \"").unwrap() + 9;
    let end = code + text[code..].find('"').unwrap();
    let folder = folder(&format!("{name}-genesis"));
    std::fs::create_dir_all(&folder).unwrap();
    let path = folder.join("genesis.json");
    let text = format!("{}{CALLED_CODE}{}", &text[..code], &text[end..]);
    std::fs::write(&path, text).unwrap();
    String::from(path.to_str().unwrap())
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
        static SEED: AtomicU16 = AtomicU16::new(1);
        let mut random = Random::new([SEED.fetch_add(1, Ordering::Relaxed) as u8; 32]);
        let name = enode(client);
        let (key, address) = read_enode(&name).unwrap();
        let own = Key::fresh(&mut random);
        let mut stream = TcpStream::connect(address).unwrap();
        let patience = Some(Duration::from_secs(20));
        stream.set_read_timeout(patience).unwrap();
        let opening = Opening::new(&own, &key, &mut random).unwrap();
        stream.write_all(&opening.message).unwrap();
        let mut answer = vec![0; 2];
        stream.read_exact(&mut answer).unwrap();
        let size = u16::from_be_bytes([answer[0], answer[1]]) as usize;
        answer.resize(2 + size, 0);
        stream.read_exact(&mut answer[2..]).unwrap();
        let session = opening.finish(&own, &answer, &mut random).unwrap();
        let mut other = Other {
            stream,
            sender: session.sender,
            receiver: session.receiver,
            start,
            next: 1,
        };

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
        put_bytes(&mut fields, &own.public);
        let mut hello = Vec::new();
        put_list(&mut hello, &fields);
        other.send(0, &hello);
        let (kind, payload) = other.receive().unwrap();
        assert_eq!(kind, 0);
        let hello = Hello::decode(&payload).unwrap();
        for protocol in [("eth", 71), ("snap", 1), ("snap", 2)] {
            let is_there = |(name, version): &(String, u64)| (&name[..], *version) == protocol;
            assert!(hello.protocols.iter().any(is_there), "{protocol:?}");
        }
        other.sender.is_compressed = true;
        other.receiver.is_compressed = true;
        // It has the same status, but for the version.
        let (kind, payload) = other.receive().unwrap();
        assert_eq!(kind, 16);
        other.send(16, &payload);
        other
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
    let client = Client::start_with(folder("parts"), &genesis, &["--listen", &next_address()]);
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
    let options = ["--listen", &next_address()];
    let client = Client::start_with(folder("lists"), &genesis, &options);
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
