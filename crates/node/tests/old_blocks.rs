// Old blocks leave the memory, and nobody who asks for them can tell.

use hashes::keccak256;
use json::{Json, hex, parse, to_hex, write};
use rlp::{put_bytes, put_list, put_u64, put_u256};

use node::{Node, respond};
use u256::U256;

const GENESIS: &[u8] = include_bytes!("../../../bin/client/tests/genesis-1.json");
const NO_BLOCK: &str = "0x0000000000000000000000000000000000000000000000000000000000000000";
/// The account of the private key 1.
const SENDER: &str = "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf";
const LAST: u64 = 1400;
/// How many blocks before the last saved state stay in memory.
const RECENT: u64 = 1024;

fn ask(node: &mut Node, method: &str, parameters: &str) -> Json {
    let request = format!("{{\"id\":1,\"method\":\"{method}\",\"params\":{parameters}}}");
    let request = parse(request.as_bytes()).unwrap();
    let answer = respond(node, &request, true, &mut Vec::new());
    let answer = parse(write(&answer).as_bytes()).unwrap();
    match answer.get("result") {
        Some(result) => result.clone(),
        None => panic!("{method}: {}", write(&answer)),
    }
}

fn open(folder: &str) -> Node {
    let mut genesis = parse(GENESIS).unwrap();
    if let Json::Object(members) = &mut genesis {
        for (name, value) in members {
            if let ("alloc", Json::Object(all)) = (name.as_str(), value) {
                all.retain(|(address, _)| address != SENDER);
                let account = parse(br#"{"balance":"0xde0b6b3a7640000"}"#).unwrap();
                all.push((String::from(SENDER), account));
            }
        }
    }
    let (config, first) = genesis::read(&genesis).unwrap();
    let (mut node, order) = Node::open(config, first, folder).unwrap();
    node.is_for_tests = true;
    for hash in order {
        assert!(node.restore(&hash).unwrap());
    }
    node
}

/// A transaction that sends 1 wei.
fn transfer(nonce: u64) -> Vec<u8> {
    let mut fields = Vec::new();
    for number in [1337, nonce, 1, 2_000_000_000, 100_000] {
        put_u64(&mut fields, number);
    }
    put_bytes(&mut fields, &[0xaa; 20]);
    put_u64(&mut fields, 1);
    put_bytes(&mut fields, &[]);
    put_list(&mut fields, &[]);
    let mut message = vec![2];
    put_list(&mut message, &fields);
    // With the nonce 1, which is for tests only.
    let number = |digits| U256::from_be_slice(&hex(digits).unwrap());
    let order = number("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
    let r = number("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
    let hash = U256::from_be_slice(&keccak256(&message));
    let s = hash.add_mod(&r, &order);
    let other = order.wrapping_sub(&s);
    let (parity, s) = if other < s { (1, other) } else { (0, s) };
    put_u64(&mut fields, parity);
    put_u256(&mut fields, &r);
    put_u256(&mut fields, &s);
    let mut raw = vec![2];
    put_list(&mut raw, &fields);
    raw
}

/// All that somebody can ask about a block.
fn about(node: &mut Node, number: u64) -> String {
    let block = ask(
        node,
        "eth_getBlockByNumber",
        &format!("[\"{number:#x}\",true]"),
    );
    let hash = String::from(block.get("hash").unwrap().text().unwrap());
    let mut out = write(&block);
    for (method, parameters) in [
        ("eth_getBlockByHash", format!("[\"{hash}\",false]")),
        ("eth_getBlockReceipts", format!("[\"{hash}\"]")),
        ("eth_getLogs", format!("[{{\"blockHash\":\"{hash}\"}}]")),
        ("debug_getRawHeader", format!("[\"{number:#x}\"]")),
        ("debug_getRawBlock", format!("[\"{number:#x}\"]")),
    ] {
        out += &write(&ask(node, method, &parameters));
    }
    if number > 0 {
        let transaction = to_hex(&keccak256(&transfer(number - 1)));
        for method in ["eth_getTransactionByHash", "eth_getTransactionReceipt"] {
            let answer = ask(node, method, &format!("[\"{transaction}\"]"));
            assert_eq!(answer.get("blockHash").and_then(Json::text), Some(&*hash));
            out += &write(&answer);
        }
    }
    out
}

fn choose(node: &mut Node, head: &str) {
    let parameters = format!(
        "[{{\"headBlockHash\":\"{head}\",\"safeBlockHash\":\"{NO_BLOCK}\",\
         \"finalizedBlockHash\":\"{NO_BLOCK}\"}},null]"
    );
    let answer = ask(node, "engine_forkchoiceUpdatedV4", &parameters);
    let status = answer.get("payloadStatus").unwrap().get("status");
    assert_eq!(status.and_then(Json::text), Some("VALID"));
}

#[test]
fn old_blocks_leave_the_memory_and_come_back() {
    let folder = std::env::temp_dir().join(format!("eth-rattle-old-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    let folder = folder.to_str().unwrap();
    let mut node = open(folder);
    let some = [0, 1, 2, 49, 50, 51, 300, 1000, 1399];
    let (mut before, mut hashes) = (Vec::new(), Vec::new());
    for number in 0..=LAST {
        if number > 0 {
            let time = 1_800_000_000 + 12 * number;
            let made = ask(
                &mut node,
                "testing_commitBlockV1",
                &format!(
                    "[{{\"timestamp\":\"{time:#x}\",\"prevRandao\":\"{NO_BLOCK}\",\
                     \"suggestedFeeRecipient\":\"0x{}\",\"withdrawals\":[],\
                     \"parentBeaconBlockRoot\":\"{NO_BLOCK}\",\"slotNumber\":\"{number:#x}\",\
                     \"targetGasLimit\":\"0x3938700\"}},[\"{}\"]]",
                    "fe".repeat(20),
                    to_hex(&transfer(number - 1)),
                ),
            );
            hashes.push(String::from(made.text().unwrap()));
        }
        if some.contains(&number) {
            before.push(about(&mut node, number));
        }
    }
    let tip = hashes.last().unwrap().clone();

    // Those that come long before the last saved state are only on the disk. The first block
    // always stays.
    let check = |node: &mut Node, old: u64| {
        assert_eq!(node.recent_blocks() as u64, LAST + 1 - old);
        for (number, wanted) in some.iter().zip(&before) {
            assert!(about(node, *number) == *wanted, "block {number}");
        }
        assert_eq!(node.at_number(LAST + 1), None);
        assert_eq!(node.blocks_from(), 0);
    };
    let old = node.saved() - RECENT - 1;
    assert!(old > 100, "{old}");
    check(&mut node, old);

    // The chain goes back to an old block, and then to the newest one again.
    choose(&mut node, &hashes[49]);
    assert_eq!(node.head_header().number, 50);
    assert_eq!(node.at_number(51), None);
    assert_eq!(node.recent_blocks() as u64, LAST + 1);
    choose(&mut node, &tip);
    check(&mut node, 0);
    drop(node);

    // The index has all of them after a restart.
    let mut node = open(folder);
    assert_eq!(node.head_header().number, LAST);
    check(&mut node, old);
    let _ = std::fs::remove_dir_all(folder);
}

/// What users see after a restart is the block that was chosen last, not the last one that came.
#[test]
fn a_restart_keeps_the_chosen_head() {
    let folder = std::env::temp_dir().join(format!("eth-rattle-chosen-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    let folder = folder.to_str().unwrap();
    let commit = |node: &mut Node, number: u64, transactions: &str| {
        let time = 1_800_000_000 + 12 * number;
        let made = ask(
            node,
            "testing_commitBlockV1",
            &format!(
                "[{{\"timestamp\":\"{time:#x}\",\"prevRandao\":\"{NO_BLOCK}\",\
                 \"suggestedFeeRecipient\":\"0x{}\",\"withdrawals\":[],\
                 \"parentBeaconBlockRoot\":\"{NO_BLOCK}\",\"slotNumber\":\"{number:#x}\",\
                 \"targetGasLimit\":\"0x3938700\"}},[{transactions}]]",
                "fe".repeat(20),
            ),
        );
        String::from(made.text().unwrap())
    };
    let mut node = open(folder);
    let mut hashes = Vec::new();
    for number in 1..=3 {
        let raw = format!("\"{}\"", to_hex(&transfer(number - 1)));
        hashes.push(commit(&mut node, number, &raw));
    }
    choose(&mut node, &hashes[1]);
    let sibling = commit(&mut node, 3, "");
    assert_ne!(sibling, hashes[2]);
    let head = |node: &mut Node| {
        let count = ask(
            node,
            "eth_getTransactionCount",
            &format!("[\"{SENDER}\",\"latest\"]"),
        );
        (to_hex(&node.head_header().hash), write(&count))
    };
    let (first, second) = (
        (hashes[2].clone(), String::from("\"0x3\"")),
        (sibling.clone(), String::from("\"0x2\"")),
    );
    assert_eq!(head(&mut node), second);
    // Each is the last one that came or the first, and has to be there after two restarts.
    for (hash, wanted) in [
        (&hashes[2], &first),
        (&sibling, &second),
        (&hashes[2], &first),
    ] {
        choose(&mut node, hash);
        for _ in 0..2 {
            drop(node);
            node = open(folder);
            assert_eq!(head(&mut node), *wanted);
        }
    }
    // A block that came and wasn't chosen doesn't become the head either.
    choose(&mut node, &hashes[1]);
    drop(node);
    node = open(folder);
    assert_eq!(node.head_header().number, 2);
    choose(&mut node, &hashes[2]);
    drop(node);

    // Without the file, or with a damaged one, it is the last one that came.
    let file = format!("{folder}/blocks/head");
    let good = std::fs::read(&file).unwrap();
    let mut wrong = good.clone();
    wrong[5] ^= 1;
    for bytes in [&wrong[..], &good[..20], &[]] {
        std::fs::write(&file, bytes).unwrap();
        assert_eq!(head(&mut open(folder)), second);
    }
    std::fs::write(&file, &good).unwrap();
    assert_eq!(head(&mut open(folder)), first);
    let _ = std::fs::remove_dir_all(folder);
}
