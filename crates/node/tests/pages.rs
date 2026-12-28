// Answers about blocks, which need the node only at their start.

use hashes::keccak256;
use json::{Json, hex, parse, to_hex, write};
use rlp::{put_bytes, put_list, put_u64, put_u256};

use node::{Node, begin};
use u256::U256;

const GENESIS: &[u8] = include_bytes!("../../../bin/client/tests/genesis-1.json");
const NO_BLOCK: &str = "0x0000000000000000000000000000000000000000000000000000000000000000";
/// The account of the private key 1.
const SENDER: &str = "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf";
/// Its code writes a log without topics.
const CONTRACT: &str = "0xcccccccccccccccccccccccccccccccccccccccc";
const ONLY_CONTRACT: &str = "[{\"fromBlock\":\"0x0\",\"toBlock\":\"0x1\",\
    \"address\":\"0xcccccccccccccccccccccccccccccccccccccccc\"}]";
const GAS_LIMIT: &str = "0xee6b280";
/// Enough for several threads.
const COUNT: u64 = 40;

fn request(method: &str, parameters: &str) -> Json {
    let text = format!("{{\"id\":7,\"method\":\"{method}\",\"params\":{parameters}}}");
    parse(text.as_bytes()).unwrap()
}

fn read(answer: &Json) -> Json {
    let answer = parse(write(answer).as_bytes()).unwrap();
    assert_eq!(answer.get("id"), Some(&Json::Number(String::from("7"))));
    match answer.get("result") {
        Some(result) => result.clone(),
        None => panic!("{}", write(&answer)),
    }
}

fn ask(node: &mut Node, method: &str, parameters: &str) -> Json {
    read(
        &begin(node, &request(method, parameters), None)
            .finish()
            .unwrap(),
    )
}

fn open(folder: &str) -> Node {
    let mut genesis = parse(GENESIS).unwrap();
    if let Json::Object(members) = &mut genesis {
        for (name, value) in members {
            if name == "gasLimit" {
                *value = Json::Text(String::from(GAS_LIMIT));
                continue;
            }
            if let ("alloc", Json::Object(all)) = (name.as_str(), value) {
                all.retain(|(address, _)| address != SENDER);
                let account = parse(br#"{"balance":"0xde0b6b3a7640000"}"#).unwrap();
                all.push((String::from(SENDER), account));
                let account = parse(br#"{"balance":"0x0","code":"0x60006000a000"}"#).unwrap();
                all.push((String::from(CONTRACT), account));
                // Writes 19 logs with 100,000 bytes each.
                let code = "620186a05fa0".repeat(19);
                let account = format!("{{\"balance\":\"0x0\",\"code\":\"0x{code}\"}}");
                let account = parse(account.as_bytes()).unwrap();
                all.push((format!("0x{}", "dd".repeat(20)), account));
            }
        }
    }
    let (config, first) = genesis::read(&genesis).unwrap();
    let (mut node, _) = Node::open(config, first, folder).unwrap();
    node.is_for_tests = true;
    node
}

/// A transaction that sends 1 wei. Every third one goes to the contract.
fn transfer(nonce: u64) -> Vec<u8> {
    signed(nonce, if nonce % 3 == 0 { 0xcc } else { 0xaa }, 1_000_000)
}

/// One to an account whose address has only this byte.
fn signed(nonce: u64, to: u8, gas: u64) -> Vec<u8> {
    let mut fields = Vec::new();
    for number in [1337, nonce, 1, 2_000_000_000, gas] {
        put_u64(&mut fields, number);
    }
    put_bytes(&mut fields, &[to; 20]);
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

fn text(value: &Json, name: &str) -> String {
    String::from(value.get(name).and_then(Json::text).unwrap())
}

/// Makes a block of transfers after the last one.
fn commit(node: &mut Node, number: u64) {
    let own = |index| transfer((number - 1) * COUNT + index);
    commit_all(node, number, (0..COUNT).map(own).collect());
}

/// Makes a block of these transactions.
fn commit_all(node: &mut Node, number: u64, all: Vec<Vec<u8>>) {
    let raw = all.iter().map(|bytes| format!("\"{}\"", to_hex(bytes)));
    let raw: Vec<String> = raw.collect();
    let time = 1_800_000_000 + 12 * number;
    let parameters = format!(
        "[{{\"timestamp\":\"{time:#x}\",\"prevRandao\":\"{NO_BLOCK}\",\
         \"suggestedFeeRecipient\":\"0x{}\",\"withdrawals\":[],\
         \"parentBeaconBlockRoot\":\"{NO_BLOCK}\",\"slotNumber\":\"{number:#x}\",\
         \"targetGasLimit\":\"{GAS_LIMIT}\"}},[{}]]",
        "fe".repeat(20),
        raw.join(","),
    );
    ask(node, "testing_commitBlockV1", &parameters);
}

#[test]
fn many_ask_while_the_node_goes_on() {
    let folder = std::env::temp_dir().join(format!("eth-rattle-pages-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    let folder = folder.to_str().unwrap();
    let mut node = open(folder);
    for number in 1..=2 {
        commit(&mut node, number);
    }

    // Each transaction by itself, as text.
    let (mut whole, mut receipts, mut logs) = (Vec::new(), Vec::new(), Vec::new());
    for nonce in 0..COUNT {
        let hash = to_hex(&keccak256(&transfer(nonce)));
        let one = ask(
            &mut node,
            "eth_getTransactionByHash",
            &format!("[\"{hash}\"]"),
        );
        assert_eq!(text(&one, "hash"), hash);
        assert_eq!(text(&one, "from"), SENDER);
        let place = format!("[\"0x1\",\"{nonce:#x}\"]");
        let same = ask(&mut node, "eth_getTransactionByBlockNumberAndIndex", &place);
        assert_eq!(one, same);
        whole.push(one);
        let receipt = ask(
            &mut node,
            "eth_getTransactionReceipt",
            &format!("[\"{hash}\"]"),
        );
        assert_eq!(text(&receipt, "from"), SENDER);
        let own = receipt.get("logs").unwrap().items();
        // The transfer itself is one too (EIP-7708).
        assert_eq!(own.len() as u64, 1 + (nonce % 3 == 0) as u64);
        logs.extend_from_slice(own);
        receipts.push(receipt);
    }
    let missing = ask(
        &mut node,
        "eth_getTransactionByHash",
        &format!("[\"{NO_BLOCK}\"]"),
    );
    assert_eq!(missing, Json::Null);

    // All the first steps come before anybody does a second one, and the head goes back in
    // between. Those that come later find what the others have left.
    let questions = [
        ("eth_getBlockByNumber", "[\"0x1\",true]"),
        ("eth_getBlockByNumber", "[\"0x1\",false]"),
        ("eth_getBlockReceipts", "[\"0x1\"]"),
        (
            "eth_getLogs",
            "[{\"fromBlock\":\"0x1\",\"toBlock\":\"0x1\"}]",
        ),
        ("eth_getLogs", ONLY_CONTRACT),
        ("eth_feeHistory", "[\"0x2\",\"0x2\",[10,90]]"),
        ("eth_gasPrice", "[]"),
    ];
    for _ in 0..2 {
        let mut replies = Vec::new();
        for _ in 0..4 {
            for (method, parameters) in questions {
                replies.push(begin(&mut node, &request(method, parameters), None));
            }
        }
        let answers: Vec<Json> = std::thread::scope(|scope| {
            let all: Vec<_> = replies
                .into_iter()
                .map(|reply| scope.spawn(move || read(&reply.finish().unwrap())))
                .collect();
            all.into_iter().map(|one| one.join().unwrap()).collect()
        });
        for (index, answer) in answers.iter().enumerate() {
            assert_eq!(answer, &answers[index % questions.len()]);
        }
        assert_eq!(answers[0].get("transactions").unwrap().items(), whole);
        for (hash, one) in answers[1]
            .get("transactions")
            .unwrap()
            .items()
            .iter()
            .zip(&whole)
        {
            assert_eq!(Some(hash), one.get("hash"));
        }
        assert_eq!(answers[2].items(), receipts);
        assert_eq!(answers[3].items(), logs);
        let is_own = |log: &&Json| log.get("address").and_then(Json::text) == Some(CONTRACT);
        let own: Vec<Json> = logs.iter().filter(is_own).cloned().collect();
        assert_eq!(own.len() as u64, COUNT.div_ceil(3));
        assert_eq!(answers[4].items(), own);
        // All have offered 1 wei.
        let rewards = answers[5].get("reward").unwrap().items();
        assert_eq!(rewards.len(), 2);
        for reward in rewards {
            assert_eq!(write(reward), "[\"0x1\",\"0x1\"]");
        }
    }

    // What is asked about the state after the first block doesn't change when the node goes to
    // others and adds one.
    let call = format!("{{\"from\":\"{SENDER}\",\"to\":\"{CONTRACT}\",\"value\":\"0x5\"}}");
    let questions = [
        ("eth_getBalance", format!("[\"{CONTRACT}\",\"0x1\"]")),
        ("eth_getTransactionCount", format!("[\"{SENDER}\",\"0x1\"]")),
        ("eth_getCode", format!("[\"{CONTRACT}\",\"0x1\"]")),
        (
            "eth_getStorageAt",
            format!("[\"{CONTRACT}\",\"0x0\",\"0x1\"]"),
        ),
        (
            "eth_getStorageValues",
            format!("[{{\"{CONTRACT}\":[\"0x0\"]}},\"0x1\"]"),
        ),
        ("eth_getProof", format!("[\"{SENDER}\",[\"0x0\"],\"0x1\"]")),
        ("eth_call", format!("[{call},\"0x1\"]")),
        ("eth_estimateGas", format!("[{call},\"0x1\"]")),
        ("eth_createAccessList", format!("[{call},\"0x1\"]")),
    ];
    let mut before = Vec::new();
    let mut replies = Vec::new();
    for (method, parameters) in &questions {
        before.push(ask(&mut node, method, parameters));
        replies.push(begin(&mut node, &request(method, parameters), None));
        replies.push(begin(&mut node, &request(method, parameters), None));
    }
    assert_eq!(before[0], Json::Text(format!("{:#x}", COUNT.div_ceil(3))));
    assert_eq!(before[1], Json::Text(format!("{COUNT:#x}")));
    assert_eq!(before[2], Json::Text(String::from("0x60006000a000")));
    commit(&mut node, 3);
    let latest = format!("[\"{SENDER}\",\"latest\"]");
    let count = ask(&mut node, "eth_getTransactionCount", &latest);
    assert_eq!(count, Json::Text(format!("{:#x}", 3 * COUNT)));
    std::thread::scope(|scope| {
        for (index, reply) in replies.into_iter().enumerate() {
            let before = &before[index / 2];
            scope.spawn(move || assert_eq!(&read(&reply.finish().unwrap()), before));
        }
    });
    drop(node);
    let _ = std::fs::remove_dir_all(folder);
}

/// A few logs can be as long as thousands of others.
#[test]
fn long_logs_are_limited_too() {
    let folder = std::env::temp_dir().join(format!("eth-rattle-logs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    let mut node = open(folder.to_str().unwrap());
    // The first block has 11.4 MB of them as text, and the second one 45.6 MB.
    let mut nonces = 0..15;
    for (number, count) in [(1, 3), (2, 12)] {
        let all = nonces.by_ref().take(count);
        let all = all.map(|nonce| signed(nonce, 0xdd, 16_000_000));
        commit_all(&mut node, number, all.collect());
    }
    let address = format!("\"address\":\"0x{}\"", "dd".repeat(20));
    let range = |from: u64, to: u64| {
        format!("[{{\"fromBlock\":\"{from:#x}\",\"toBlock\":\"{to:#x}\",{address}}}]")
    };
    // A block by itself always has an answer.
    for (number, count) in [(1, 57), (2, 228)] {
        let logs = ask(&mut node, "eth_getLogs", &range(number, number));
        let logs = logs.items();
        assert_eq!(logs.len(), count);
        assert!(logs.iter().all(|log| text(log, "data").len() == 200_002));
    }
    let answer = begin(&mut node, &request("eth_getLogs", &range(1, 2)), None).finish();
    let answer = answer.unwrap();
    let error = answer.get("error").unwrap();
    assert_eq!(text(error, "message"), "more than 32 MiB of logs");
    std::fs::remove_dir_all(&folder).unwrap();
}
