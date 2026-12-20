// This node's own blocks have to be ready in time, whatever waits in the pool.

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use hashes::keccak256;
use json::{Json, hex, parse, to_hex, write};
use node::{Node, respond};
use rlp::{put_bytes, put_list, put_u64, put_u256};
use u256::U256;

const GENESIS: &str = include_str!("../../../bin/client/tests/genesis-1.json");
const NO_BLOCK: &str = "0x0000000000000000000000000000000000000000000000000000000000000000";
/// The accounts of the private keys 1, 2 and 3.
const SENDERS: [&str; 3] = [
    "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf",
    "0x2b5ad5c4795c026514f8317c7a215e218dccd6cf",
    "0x6813eb9362372eef6200f3b1dbc3f819671cba69",
];
/// A contract that does nothing until its gas is gone.
const LOOP: [u8; 20] = [0xbb; 20];
/// One that calls the contract at 14 with 100 points and numbers, which are all zeros.
const SUM: [u8; 20] = [0xcc; 20];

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
        let (a, b) = (to_hex(&LOOP), to_hex(&SUM));
        accounts.push((&a, r#"{"balance":"0x0","code":"0x5b600056"}"#));
        accounts.push((
            &b,
            r#"{"balance":"0x0","code":"0x6101006000617080600060006000600e5af1600055"}"#,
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
        // With the nonce 1, which is for tests only.
        let number = |digits| U256::from_be_slice(&hex(digits).unwrap());
        let order = number("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
        let r = number("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
        let hash = U256::from_be_slice(&keccak256(&message));
        let s = hash.add_mod(&r.mul_mod(&U256::from_u64(sender), &order), &order);
        let other = order.wrapping_sub(&s);
        let (parity, s) = if other < s { (1, other) } else { (0, s) };
        put_u64(&mut fields, parity);
        put_u256(&mut fields, &r);
        put_u256(&mut fields, &s);
        let mut raw = vec![2];
        put_list(&mut raw, &fields);
        text(&self.call("eth_sendRawTransaction", &format!("[\"{}\"]", to_hex(&raw))))
    }

    fn head(&mut self) -> String {
        let block = self.call("eth_getBlockByNumber", "[\"latest\",false]");
        text(block.get("hash").unwrap())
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

#[test]
fn has_a_spare_block() {
    let mut tester = Tester::start("spare");
    assert!(!tester.node.prepare());
    tester.send(1, 0, 21_000, &[0xaa; 20]);
    let head = tester.head();
    let id = tester.ask(&head, 1);
    // First one without transactions, and then one with them.
    assert!(tester.node.prepare());
    assert!(tester.node.prepare());
    assert!(!tester.node.prepare());
    // What comes after that is in the block too.
    tester.send(2, 0, 21_000, &[0xaa; 20]);
    let (one, count) = tester.fetch(&id);
    assert_eq!(count, 2);
    assert!(!tester.node.prepare());

    // Something more urgent comes in between each time, so at some point it gives up. Who
    // fetches the block still gets one with transactions.
    tester.send(1, 1, 21_000, &[0xaa; 20]);
    tester.send(2, 1, 100_000, &LOOP);
    let id = tester.ask(&one, 2);
    tester.node.urgent.fetch_add(1, Ordering::SeqCst);
    let mut tries = 0;
    while tester.node.prepare() {
        tries += 1;
    }
    assert!(tries > 1 && tries < 10, "{tries}");
    tester.node.urgent.fetch_sub(1, Ordering::SeqCst);
    let (two, count) = tester.fetch(&id);
    assert_eq!(count, 2);

    // Nobody needs one that comes after another block than the head.
    tester.ask(&one, 3);
    tester.call(
        "engine_forkchoiceUpdatedV4",
        &format!(
            "[{{\"headBlockHash\":\"{two}\",\"safeBlockHash\":\"{NO_BLOCK}\",\
             \"finalizedBlockHash\":\"{NO_BLOCK}\"}},null]"
        ),
    );
    assert_eq!(tester.head(), two);
    assert!(!tester.node.prepare());
}
