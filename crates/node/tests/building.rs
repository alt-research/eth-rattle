// This node's own blocks have to be ready in time, whatever waits in the pool.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use chain::{Config, Header};
use engine::{Readers, Underway, read_payload};
use hashes::keccak256;
use json::{Json, hex, parse, to_hex, write};
use node::{Node, Status, Subscriptions, respond, respond_to};
use rlp::{put_bytes, put_list, put_u64, put_u256};
use trie::ordered_root;
use u256::U256;

const GENESIS: &str = include_str!("../../../bin/client/tests/genesis-1.json");
const NO_BLOCK: &str = "0x0000000000000000000000000000000000000000000000000000000000000000";
/// The accounts of the private keys 1, 2, 3 and 4.
const SENDERS: [&str; 4] = [
    "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf",
    "0x2b5ad5c4795c026514f8317c7a215e218dccd6cf",
    "0x6813eb9362372eef6200f3b1dbc3f819671cba69",
    "0x1eff47bc3a10a45d4b230b5d10e37751fe6aa718",
];
/// A contract that does nothing until its gas is gone.
const LOOP: [u8; 20] = [0xbb; 20];
/// One that calls the contract at 14 with 100 points and numbers, which are all zeros.
const SUM: [u8; 20] = [0xcc; 20];

/// One that hashes 16 kB again and again.
const HASHES: [u8; 20] = [0xee; 20];
/// One that checks two pairs of points with the contract at 8, again and again.
const PAIRS: [u8; 20] = [0xdd; 20];

/// The signature of an account by its private key, with the nonce 1, which is for tests only.
fn sign(key: u64, message: &[u8]) -> (u64, U256, U256) {
    let number = |digits| U256::from_be_slice(&hex(digits).unwrap());
    let order = number("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
    let r = number("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
    let hash = U256::from_be_slice(&keccak256(message));
    let s = hash.add_mod(&r.mul_mod(&U256::from_u64(key), &order), &order);
    let other = order.wrapping_sub(&s);
    let (parity, s) = if other < s { (1, other) } else { (0, s) };
    (parity, r, s)
}

/// A transaction of type 0.
fn old_transaction(sender: u64, nonce: u64, to: &[u8; 20]) -> Vec<u8> {
    let mut fields = Vec::new();
    put_u64(&mut fields, nonce);
    put_u64(&mut fields, 50_000_000_000);
    put_u64(&mut fields, 300_000);
    put_bytes(&mut fields, to);
    put_u64(&mut fields, 0);
    put_bytes(&mut fields, &[]);
    let mut message = Vec::new();
    let mut signed = fields.clone();
    put_u64(&mut signed, 1337);
    put_u64(&mut signed, 0);
    put_u64(&mut signed, 0);
    put_list(&mut message, &signed);
    let (parity, r, s) = sign(sender, &message);
    put_u64(&mut fields, 2 * 1337 + 35 + parity);
    put_u256(&mut fields, &r);
    put_u256(&mut fields, &s);
    let mut raw = Vec::new();
    put_list(&mut raw, &fields);
    raw
}

struct Tester {
    node: Node,
    folder: String,
}

impl Drop for Tester {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

fn text(value: &Json) -> String {
    String::from(value.text().unwrap())
}

impl Tester {
    fn start(name: &str) -> Tester {
        let mut genesis = parse(GENESIS.as_bytes()).unwrap();
        let mut accounts = Vec::new();
        for sender in SENDERS {
            accounts.push((sender, r#"{"balance":"0xde0b6b3a7640000"}"#));
        }
        let (a, b, c) = (to_hex(&LOOP), to_hex(&SUM), to_hex(&PAIRS));
        let d = to_hex(&HASHES);
        accounts.push((
            &d,
            r#"{"balance":"0x0","code":"0x5b614000600020506000565b"}"#,
        ));
        accounts.push((&a, r#"{"balance":"0x0","code":"0x5b600056"}"#));
        accounts.push((
            &b,
            r#"{"balance":"0x0","code":"0x6101006000617080600060006000600e5af1600055"}"#,
        ));
        accounts.push((
            &c,
            r#"{"balance":"0x0","code":"0x5b60006000610180600060085afa50600056"}"#,
        ));
        if let Json::Object(members) = &mut genesis {
            let found = members.iter_mut().find(|(name, _)| name == "alloc");
            if let Some((_, Json::Object(all))) = found {
                all.retain(|(address, _)| !accounts.iter().any(|(other, _)| other == address));
                for (address, account) in accounts {
                    let account = parse(account.as_bytes()).unwrap();
                    all.push((String::from(address), account));
                }
            }
        }
        let (config, first) = genesis::read(&genesis).unwrap();
        let folder = std::env::temp_dir().join(format!("building-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        let folder = String::from(folder.to_str().unwrap());
        Tester {
            node: Node::open(config, first, &folder).unwrap().0,
            folder,
        }
    }

    fn call(&mut self, method: &str, parameters: &str) -> Json {
        let request = format!("{{\"id\":1,\"method\":\"{method}\",\"params\":{parameters}}}");
        let request = parse(request.as_bytes()).unwrap();
        let answer = respond(&mut self.node, &request, true, &mut Vec::new());
        let answer = parse(write(&answer).as_bytes()).unwrap();
        match answer.get("result") {
            Some(result) => result.clone(),
            None => panic!("{method}: {}", write(&answer)),
        }
    }

    /// Puts a transaction into the pool, and returns its hash. A later sender pays more.
    fn send(&mut self, sender: u64, nonce: u64, gas: u64, to: &[u8; 20]) -> String {
        let mut fields = Vec::new();
        put_u64(&mut fields, 1337);
        put_u64(&mut fields, nonce);
        put_u64(&mut fields, sender * 1_000_000_000);
        put_u64(&mut fields, 50_000_000_000);
        put_u64(&mut fields, gas);
        put_bytes(&mut fields, to);
        put_u64(&mut fields, 0);
        put_bytes(&mut fields, &[]);
        put_list(&mut fields, &[]);
        let mut message = vec![2];
        put_list(&mut message, &fields);
        let (parity, r, s) = sign(sender, &message);
        put_u64(&mut fields, parity);
        put_u256(&mut fields, &r);
        put_u256(&mut fields, &s);
        let mut raw = vec![2];
        put_list(&mut raw, &fields);
        self.send_raw(&raw)
    }

    fn send_raw(&mut self, raw: &[u8]) -> String {
        text(&self.call("eth_sendRawTransaction", &format!("[\"{}\"]", to_hex(raw))))
    }

    /// Waits until the node would make a better block.
    fn wait(&self) {
        std::thread::sleep(Duration::from_millis(600));
    }

    fn head(&mut self) -> String {
        let block = self.call("eth_getBlockByNumber", "[\"latest\",false]");
        text(block.get("hash").unwrap())
    }

    /// Makes a block the head, and returns the head.
    fn choose(&mut self, block: &str) -> String {
        let parameters = format!(
            "[{{\"headBlockHash\":\"{block}\",\"safeBlockHash\":\"{NO_BLOCK}\",\
             \"finalizedBlockHash\":\"{NO_BLOCK}\"}},null]"
        );
        self.call("engine_forkchoiceUpdatedV4", &parameters);
        self.head()
    }

    /// Asks for the next block, and returns its name.
    fn ask(&mut self, head: &str, slot: u64) -> Json {
        let time = 1_800_000_000 + 12 * slot;
        let parameters = format!(
            "[{{\"headBlockHash\":\"{head}\",\"safeBlockHash\":\"{NO_BLOCK}\",\
             \"finalizedBlockHash\":\"{NO_BLOCK}\"}},{{\"timestamp\":\"{time:#x}\",\
             \"prevRandao\":\"{NO_BLOCK}\",\"suggestedFeeRecipient\":\"0x{}\",\
             \"withdrawals\":[],\"parentBeaconBlockRoot\":\"{NO_BLOCK}\",\
             \"slotNumber\":\"{slot:#x}\",\"targetGasLimit\":\"0x3938700\"}}]",
            "fe".repeat(20),
        );
        let chosen = self.call("engine_forkchoiceUpdatedV4", &parameters);
        chosen.get("payloadId").unwrap().clone()
    }

    /// Fetches a block, has the node run it, and returns how many transactions it has.
    fn fetch(&mut self, id: &Json) -> (String, usize) {
        let made = self.call("engine_getPayloadV6", &format!("[{}]", write(id)));
        let payload = made.get("executionPayload").unwrap();
        let requests = write(made.get("executionRequests").unwrap());
        let parameters = format!("[{},[],\"{NO_BLOCK}\",{requests}]", write(payload));
        let status = self.call("engine_newPayloadV5", &parameters);
        assert_eq!(text(status.get("status").unwrap()), "VALID");
        (
            text(payload.get("blockHash").unwrap()),
            payload.get("transactions").unwrap().items().len(),
        )
    }
}

#[test]
fn leaves_out_what_is_too_slow() {
    let mut tester = Tester::start("slow");
    tester.node.each_time = Duration::from_millis(5);
    // Those that take long pay the most, so they come first.
    tester.send(3, 0, 16_000_000, &LOOP);
    tester.send(2, 0, 5_000_000, &SUM);
    tester.send(1, 0, 21_000, &[0xaa; 20]);
    let head = tester.head();
    let id = tester.ask(&head, 1);
    let start = Instant::now();
    let (one, count) = tester.fetch(&id);
    assert_eq!(count, 1);
    assert!(start.elapsed() < Duration::from_secs(2));

    // It remembers them, so more time doesn't bring them back.
    tester.node.each_time = Duration::from_secs(100);
    tester.send(1, 1, 21_000, &[0xaa; 20]);
    let id = tester.ask(&one, 2);
    assert_eq!(tester.fetch(&id).1, 1);
}

#[test]
fn takes_them_if_there_is_time() {
    let mut tester = Tester::start("patient");
    tester.node.each_time = Duration::from_secs(100);
    tester.send(3, 0, 16_000_000, &LOOP);
    tester.send(2, 0, 5_000_000, &SUM);
    tester.send(1, 0, 21_000, &[0xaa; 20]);
    let head = tester.head();
    let id = tester.ask(&head, 1);
    // The loop alone may take all the time that there is.
    let (_, count) = tester.fetch(&id);
    assert!(count >= 1 && count <= 3, "{count}");
}

/// Makes a block as a thread of its own would. Returns how many transactions it has.
fn build(node: &mut Node) -> Option<usize> {
    let mut builder = node.start_build()?;
    let built = builder.run().unwrap();
    let count = built.transactions.len();
    node.end_build(&builder, built);
    Some(count)
}

#[test]
fn tries_again_without_slow_ones() {
    let mut tester = Tester::start("again");
    tester.node.has_builder = true;
    // Less time than one of the slow ones takes, however fast pairings are.
    tester.node.each_time = Duration::from_millis(50);
    // These pay more than the last one, and take all the time that there is.
    for sender in 2..5 {
        tester.send(sender, 0, 16_000_000, &PAIRS);
    }
    tester.send(1, 0, 21_000, &[0xaa; 20]);
    let head = tester.head();
    let id = tester.ask(&head, 1);
    let mut counts = Vec::new();
    while let Some(count) = build(&mut tester.node) {
        counts.push(count);
    }
    assert!(counts.len() > 1 && counts.len() < 5, "{counts:?}");
    assert_eq!(tester.fetch(&id).1, 1);
}

#[test]
fn takes_more_time_for_better_blocks() {
    let mut tester = Tester::start("full");
    tester.node.has_builder = true;
    // Each takes a while, and together they take longer than the first block may.
    for nonce in 0..40 {
        for sender in 1..5 {
            tester.send(sender, nonce, 300_000, &HASHES);
        }
    }
    let head = tester.head();
    let id = tester.ask(&head, 1);
    let mut counts = Vec::new();
    while let Some(count) = build(&mut tester.node) {
        counts.push(count);
    }
    assert_eq!(counts.last(), Some(&160), "{counts:?}");
    assert_eq!(tester.fetch(&id).1, 160);
}

/// With many changes, several threads look for the new state's root. All of them need what is
/// only on disk.
#[test]
fn makes_blocks_with_many_changes() {
    let mut tester = Tester::start("many");
    tester.node.has_builder = true;
    let mut head = tester.head();
    for slot in 1..4 {
        for nonce in 0..64 {
            for sender in 1..5 {
                let mut to = [slot as u8; 20];
                (to[0], to[1]) = (nonce as u8, sender as u8);
                tester.send(sender, 64 * (slot - 1) + nonce, 300_000, &to);
            }
        }
        let id = tester.ask(&head, slot);
        while build(&mut tester.node).is_some() {}
        let (next, count) = tester.fetch(&id);
        assert_eq!(count, 256);
        head = tester.choose(&next);
    }
}

#[test]
fn makes_better_blocks_until_one_is_fetched() {
    let mut tester = Tester::start("better");
    tester.node.has_builder = true;
    tester.node.each_time = Duration::from_millis(50);
    assert_eq!(build(&mut tester.node), None);
    tester.send(1, 0, 21_000, &[0xaa; 20]);
    let head = tester.head();
    let id = tester.ask(&head, 1);
    assert_eq!(build(&mut tester.node), Some(1));
    // Only something new is a reason for another one, and not at once.
    tester.wait();
    assert_eq!(build(&mut tester.node), None);
    tester.send(2, 0, 21_000, &[0xaa; 20]);
    tester.send(3, 0, 16_000_000, &PAIRS);
    assert_eq!(build(&mut tester.node), Some(2));
    // One that comes too late changes nothing.
    tester.send(1, 1, 21_000, &[0xaa; 20]);
    tester.wait();
    let mut late = tester.node.start_build().unwrap();
    let (one, count) = tester.fetch(&id);
    assert_eq!(count, 2);
    let built = late.run().unwrap();
    assert_eq!(built.transactions.len(), 3);
    tester.node.end_build(&late, built);
    assert_eq!(tester.fetch(&id), (one.clone(), 2));
    assert_eq!(build(&mut tester.node), None);

    // If it isn't ready when somebody fetches it, there is an empty one.
    let id = tester.ask(&one, 2);
    let start = Instant::now();
    let (two, count) = tester.fetch(&id);
    assert_eq!(count, 0);
    assert!(start.elapsed() < Duration::from_millis(500));

    // Nobody needs one that comes after another block than the head.
    tester.ask(&one, 3);
    assert_eq!(tester.choose(&two), two);
    assert_eq!(build(&mut tester.node), None);
}

/// Whether some answers without the node are the same as with it, and the head's number is right.
fn check_quick(node: &mut Node, number: &str) {
    let quick = Arc::clone(node.quick());
    for method in [
        "eth_blockNumber",
        "eth_chainId",
        "net_version",
        "web3_clientVersion",
    ] {
        for id in ["", "\"id\":7,", "\"id\":\"a\","] {
            let request = format!("{{{id}\"method\":\"{method}\",\"params\":[]}}");
            let request = parse(request.as_bytes()).unwrap();
            let answer = write(&quick.answer(&request).unwrap());
            assert_eq!(
                answer,
                write(&respond(node, &request, false, &mut Vec::new()))
            );
            if method == "eth_blockNumber" {
                assert!(answer.contains(&format!("\"{number}\"")), "{answer}");
            }
        }
    }
    for request in [
        "{}",
        "[]",
        "{\"method\":1}",
        "{\"method\":\"eth_getBalance\"}",
    ] {
        assert!(quick.answer(&parse(request.as_bytes()).unwrap()).is_none());
    }
}

/// Whether questions about the newest state get the same answers from what the node has lent as
/// from the node.
fn check_lent(node: &mut Node) {
    let quick = Arc::clone(node.quick());
    let (sender, sum) = (SENDERS[1], to_hex(&SUM));
    let zero = format!("0x{}", "00".repeat(32));
    let call = format!("{{\"from\":\"{sender}\",\"to\":\"{sum}\",\"gas\":\"0x100000\"}}");
    let fails = format!("{{\"to\":\"{sum}\",\"gas\":\"0x5210\"}}");
    let mut requests = Vec::new();
    for block in ["", ",\"latest\"", ",null"] {
        for (method, first) in [
            ("eth_getBalance", format!("\"{sender}\"")),
            ("eth_getTransactionCount", format!("\"{sender}\"")),
            ("eth_getCode", format!("\"{sum}\"")),
            ("eth_getStorageAt", format!("\"{sum}\",\"0x0\"")),
            (
                "eth_getStorageValues",
                format!("{{\"{sum}\":[\"{zero}\"]}}"),
            ),
            ("eth_getProof", format!("\"{sender}\",[\"0x0\"]")),
            ("eth_call", call.clone()),
            ("eth_call", fails.clone()),
            ("eth_estimateGas", call.clone()),
            ("eth_createAccessList", call.clone()),
            // These are no questions at all.
            ("eth_getBalance", String::from("\"0x12\"")),
            ("eth_call", String::from("7")),
        ] {
            requests.push((method, format!("[{first}{block}]")));
        }
    }
    let read = |(method, parameters): &(&str, String)| {
        let request = format!("{{\"id\":5,\"method\":\"{method}\",\"params\":{parameters}}}");
        parse(request.as_bytes()).unwrap()
    };
    // The node takes the codes that the first ones have read, so all of them go there twice.
    for _ in 0..2 {
        for request in &requests {
            respond(node, &read(request), false, &mut Vec::new());
        }
    }
    let mut count = 0;
    for request in &requests {
        let request = read(request);
        let lent = quick.begin(&request).expect("the node has lent its state");
        let answer = write(&lent.finish().unwrap_or_else(|_| panic!("it has stopped")));
        let wanted = write(&respond(node, &request, false, &mut Vec::new()));
        assert_eq!(answer, wanted, "{}", write(&request));
        count += answer.contains("\"result\"") as usize;
    }
    assert_eq!(count, 3 * 9);
    // Other blocks and other questions need the node.
    for (method, parameters) in [
        ("eth_getBalance", format!("[\"{sender}\",\"0x0\"]")),
        ("eth_getBalance", format!("[\"{sender}\",\"pending\"]")),
        (
            "eth_getTransactionCount",
            format!("[\"{sender}\",\"pending\"]"),
        ),
        (
            "eth_getStorageAt",
            format!("[\"{sum}\",\"0x0\",\"earliest\"]"),
        ),
        ("eth_call", format!("[{call},{{\"blockNumber\":\"0x0\"}}]")),
        ("eth_getBlockByNumber", String::from("[\"latest\",false]")),
    ] {
        assert!(quick.begin(&read(&(method, parameters))).is_none());
    }
}

/// After each change of the head, nobody gets the state before it.
#[test]
fn lends_the_newest_state() {
    let mut tester = Tester::start("lent");
    let quick = Arc::clone(tester.node.quick());
    let sender = SENDERS[1];
    let balance = format!("{{\"method\":\"eth_getBalance\",\"params\":[\"{sender}\",\"latest\"]}}");
    let balance = parse(balance.as_bytes()).unwrap();
    assert!(quick.begin(&balance).is_none());
    check_lent(&mut tester.node);
    let first = tester.head();
    let mut seen = Vec::new();
    let (mut parent, mut blocks) = (first.clone(), Vec::new());
    for slot in 1..4 {
        tester.send(2, slot - 1, 21_000, &[0xaa; 20]);
        let id = tester.ask(&parent, slot);
        assert!(quick.begin(&balance).is_none());
        let (block, count) = tester.fetch(&id);
        assert_eq!((count, tester.choose(&block)), (1, block.clone()));
        assert!(quick.begin(&balance).is_none());
        check_lent(&mut tester.node);
        seen.push(write(
            &quick.begin(&balance).unwrap().finish().ok().unwrap(),
        ));
        (parent, blocks) = (block.clone(), [blocks, vec![block]].concat());
    }
    assert!(seen[0] != seen[1] && seen[1] != seen[2]);
    // Back to an older one, and to the newest again.
    for (block, wanted) in [(&blocks[0], &seen[0]), (&blocks[2], &seen[2])] {
        let other = tester.ask(&first, 9);
        let other = tester.fetch(&other).0;
        tester.choose(&other);
        assert!(quick.begin(&balance).is_none());
        tester.choose(block);
        assert!(quick.begin(&balance).is_none());
        check_lent(&mut tester.node);
        let answer = write(&quick.begin(&balance).unwrap().finish().ok().unwrap());
        assert_eq!(&answer, wanted);
    }
}

/// Whoever looks for work rests only until there is some.
#[test]
fn rings_when_there_is_a_block_to_make() {
    let mut tester = Tester::start("bell");
    let bell = Arc::clone(tester.node.bell());
    let first = tester.head();
    assert!(tester.node.start_build().is_none() && tester.node.next_build().is_none());
    let heard = bell.count();
    let id = tester.ask(&first, 1);
    assert_ne!(bell.count(), heard);
    let mut builder = tester.node.start_build().unwrap();
    let built = builder.run().unwrap();
    tester.node.end_build(&builder, built);
    // There is nothing to make better until somebody sends a transaction.
    assert!(tester.node.start_build().is_none() && tester.node.next_build().is_none());
    let heard = bell.count();
    tester.send(1, 0, 21_000, &[0xaa; 20]);
    assert_ne!(bell.count(), heard);
    assert!(tester.node.start_build().is_none());
    let next = tester.node.next_build().unwrap();
    assert!(next <= Duration::from_millis(500));
    std::thread::sleep(next);
    assert!(tester.node.start_build().is_some());
    let heard = bell.count();
    let block = tester.fetch(&id).0;
    assert!(tester.node.start_build().is_none() && tester.node.next_build().is_none());
    tester.choose(&block);
    assert_ne!(bell.count(), heard);
}

#[test]
fn answers_without_the_node() {
    let mut tester = Tester::start("quick");
    let first = tester.head();
    check_quick(&mut tester.node, "0x0");
    let id = tester.ask(&first, 1);
    let one = tester.fetch(&id).0;
    let id = tester.ask(&first, 3);
    let other = tester.fetch(&id).0;
    // They are here, but none is the head yet.
    check_quick(&mut tester.node, "0x0");
    assert_eq!(tester.choose(&one), one);
    check_quick(&mut tester.node, "0x1");
    let id = tester.ask(&one, 2);
    let two = tester.fetch(&id).0;
    assert_eq!(tester.choose(&two), two);
    check_quick(&mut tester.node, "0x2");
    // The chain goes over to a branch.
    assert_eq!(tester.choose(&other), other);
    check_quick(&mut tester.node, "0x1");
}

/// The parameters of a call with a payload whose transactions are others. The block's hash and
/// the root of the transactions are the right ones for that. `mark` makes it another block.
fn with_transactions(
    config: &Config,
    header: &[u8],
    made: &Json,
    items: &[Vec<u8>],
    mark: bool,
) -> String {
    let (mut header, rules) = Header::decode(header, config).unwrap();
    header.transactions_root = ordered_root(items);
    header.extra_data = vec![mark as u8];
    let hash = to_hex(&keccak256(&header.encode(rules.fork)));
    let mut texts = Vec::new();
    for item in items {
        texts.push(Json::Text(to_hex(item)));
    }
    let mut payload = made.get("executionPayload").unwrap().clone();
    if let Json::Object(members) = &mut payload {
        for (name, value) in members {
            match name.as_str() {
                "transactions" => *value = Json::List(texts.clone()),
                "blockHash" => *value = Json::Text(hash.clone()),
                "extraData" => *value = Json::Text(to_hex(&header.extra_data)),
                _ => (),
            }
        }
    }
    let requests = write(made.get("executionRequests").unwrap());
    format!("[{},[],\"{NO_BLOCK}\",{requests}]", write(&payload))
}

/// Transactions of type 0 whose borders in the payload aren't where they end. The root is that of
/// the wrong items, so for other clients the block isn't valid, though whoever puts the items
/// together finds good transactions.
#[test]
fn refuses_transactions_with_other_borders() {
    for count in [2, 9] {
        let mut tester = Tester::start("borders");
        let mut all = Vec::new();
        for nonce in 0..count {
            all.push(old_transaction(1, nonce, &[0xaa; 20]));
            tester.send_raw(&all[nonce as usize]);
        }
        let head = tester.head();
        let id = tester.ask(&head, 1);
        let made = tester.call("engine_getPayloadV6", &format!("[{}]", write(&id)));
        let good = tester.fetch(&id);
        assert_eq!(good.1, count as usize);
        let header = tester.call("debug_getRawHeader", &format!("[\"{}\"]", good.0));
        let header = header.bytes().unwrap();
        let config = tester.node.config.clone();

        // The first two are one item, all of them are, or a part of the first is in the second.
        let mut joined = vec![all[..2].concat()];
        joined.extend_from_slice(&all[2..]);
        let cut = 1 + all[0][1..].iter().position(|byte| *byte >= 0xc0).unwrap();
        let mut moved = all.clone();
        moved[1] = [&all[0][cut..], &all[1]].concat();
        moved[0].truncate(cut);
        let readers = Readers::default();
        for items in [joined, vec![all.concat()], moved] {
            // Also if threads have read them already.
            for is_ahead in [false, true] {
                let parameters = with_transactions(&config, &header, &made, &items, is_ahead);
                let call =
                    format!("{{\"method\":\"engine_newPayloadV5\",\"params\":{parameters}}}");
                let call = Arc::new(parse(call.as_bytes()).unwrap());
                let ahead = match is_ahead {
                    true => readers.read_any(&config, &call).and_then(Underway::finish),
                    false => None,
                };
                assert_eq!(ahead.is_some(), is_ahead);
                let read = call.get("params").unwrap().items();
                let payload = read_payload(&config, 5, read, ahead).unwrap();
                match tester.node.insert(payload) {
                    Status::Invalid { last_valid, .. } => assert_eq!(to_hex(&last_valid), head),
                    other => panic!("{other:?}"),
                }
            }
        }
        // The right ones are still valid.
        assert_eq!(tester.fetch(&id), good);
    }
}

fn subscribe(tester: &mut Tester, subscriptions: &mut Subscriptions, parameters: &str) -> Json {
    let request = format!("{{\"method\":\"eth_subscribe\",\"params\":{parameters}}}");
    let request = parse(request.as_bytes()).unwrap();
    respond_to(&mut tester.node, &request, subscriptions)
}

/// Somebody can wait for a lot in many ways, but not while the consensus layer waits.
#[test]
fn news_give_way_to_the_consensus_layer() {
    let mut tester = Tester::start("news");
    let mut subscriptions = Subscriptions::default();
    for _ in 0..4 {
        subscribe(&mut tester, &mut subscriptions, "[\"newHeads\"]");
    }
    let filter = write(&tester.call("eth_newBlockFilter", "[]"));
    let mut head = tester.head();
    for slot in 1..4 {
        let id = tester.ask(&head, slot);
        let block = tester.fetch(&id).0;
        head = tester.choose(&block);
    }
    let urgent = Arc::clone(&tester.node.urgent);
    urgent.fetch_add(1, Ordering::SeqCst);
    assert!(subscriptions.news(&mut tester.node).unwrap().len() <= 1);
    let some = tester.call("eth_getFilterChanges", &format!("[{filter}]"));
    assert_eq!(some.items().len(), 1);

    // The rest comes after that, and nothing twice.
    urgent.fetch_sub(1, Ordering::SeqCst);
    let mut all = Vec::new();
    loop {
        match subscriptions.news(&mut tester.node).unwrap() {
            some if some.is_empty() => break,
            some => all.extend(some.iter().map(write)),
        }
    }
    all.sort();
    all.dedup();
    assert_eq!(all.len(), 12);
    let rest = tester.call("eth_getFilterChanges", &format!("[{filter}]"));
    assert_eq!(rest.items().len(), 2);
}

/// Without limits, some requests of a few megabytes would take all memory, as filters stay.
#[test]
fn filters_have_limits() {
    let mut tester = Tester::start("limits");
    let address = |index: usize| format!("\"0x{index:040x}\"");
    let topic = |index: usize| format!("\"0x{index:064x}\"");
    let list = |count, one: &dyn Fn(usize) -> String| {
        let all: Vec<String> = (0..count).map(one).collect();
        format!("[{}]", all.join(","))
    };
    let mut refuses = |method: &str, filter: &str| {
        let request = format!("{{\"method\":\"{method}\",\"params\":[{filter}]}}");
        let request = parse(request.as_bytes()).unwrap();
        let answer = respond(&mut tester.node, &request, false, &mut Vec::new());
        answer.get("error").is_some()
    };
    for method in ["eth_newFilter", "eth_getLogs"] {
        for (count, is_refused) in [(1000, false), (1001, true)] {
            let (addresses, topics) = (list(count, &address), list(count, &topic));
            let filter = format!("{{\"address\":{addresses}}}");
            assert_eq!(refuses(method, &filter), is_refused, "{method}");
            let filter = format!("{{\"topics\":[null,{topics}]}}");
            assert_eq!(refuses(method, &filter), is_refused, "{method}");
        }
        assert!(refuses(method, "{\"topics\":[null,null,null,null,null]}"));
        assert!(!refuses(
            method,
            "{\"blockHash\":null,\"fromBlock\":null,\"toBlock\":\"latest\"}"
        ));
    }

    // One connection can have ten times as much.
    let mut subscriptions = Subscriptions::default();
    let logs = format!("[\"logs\",{{\"topics\":[{}]}}]", list(1000, &topic));
    for i in 0..11 {
        let answer = subscribe(&mut tester, &mut subscriptions, &logs);
        assert_eq!(answer.get("error").is_some(), i == 10);
    }
    let answer = subscribe(&mut tester, &mut subscriptions, "[\"newHeads\"]");
    assert!(answer.get("result").is_some());
}
