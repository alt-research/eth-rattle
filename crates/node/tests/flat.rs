// A flat state with wrong values never makes a block invalid. The node gives it up and says why,
// also if that happens while it runs the blocks after the last save again.

use std::path::Path;

use hashes::keccak256;
use json::{Json, hex, parse, to_hex, write};
use rlp::{put_bytes, put_list, put_u64, put_u256};

use node::{FlatPlace, Node, respond};
use u256::U256;

const ZERO: &str = "0x0000000000000000000000000000000000000000000000000000000000000000";
const GENESIS: &[u8] = include_bytes!("../../../bin/client/tests/genesis-1.json");
/// The account of the private key 1.
const SENDER: &str = "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf";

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

/// A node on a chain where the sender has something or not, with a flat state. Also says
/// whether that had to be made.
fn open(folder: &str, is_rich: bool) -> (Node, bool) {
    let mut genesis = parse(GENESIS).unwrap();
    if let Json::Object(members) = &mut genesis {
        for (name, value) in members {
            if let ("alloc", Json::Object(all)) = (name.as_str(), value) {
                all.retain(|(address, _)| address != SENDER);
                if is_rich {
                    let account = parse(br#"{"balance":"0xde0b6b3a7640000"}"#).unwrap();
                    all.push((String::from(SENDER), account));
                }
            }
        }
    }
    let (config, first) = genesis::read(&genesis).unwrap();
    let (mut node, order) = Node::open(config, first, folder).unwrap();
    node.is_for_tests = true;
    node.use_flat(FlatPlace {
        folder: format!("{folder}/flat"),
        secret: *b"any sixteen byte",
        least: 0,
    });
    let filler = node.take_filler(1);
    let is_new = filler.is_some();
    if let Some((filler, views)) = filler {
        for view in views {
            filler.work(view);
        }
        filler.finish().unwrap();
    }
    for hash in order {
        assert!(node.restore(&hash).unwrap());
    }
    (node, is_new)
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

fn latest(node: &mut Node) -> Json {
    ask(node, "eth_getBlockByNumber", "[\"latest\",true]")
}

fn witness(node: &mut Node) -> Vec<Vec<Vec<u8>>> {
    let found = ask(node, "debug_executionWitness", "[\"0x5\"]");
    let mut fields = Vec::new();
    for name in ["headers", "codes", "state", "keys"] {
        let mut values: Vec<_> = found
            .get(name)
            .unwrap()
            .items()
            .iter()
            .map(|value| value.bytes().unwrap())
            .collect();
        if name != "headers" {
            values.sort();
        }
        fields.push(values);
    }
    fields
}

#[test]
fn a_wrong_one_is_given_up_with_a_reason() {
    let folder = |name: &str| {
        let name = format!("eth-rattle-{name}-{}", std::process::id());
        let folder = std::env::temp_dir().join(name);
        let _ = std::fs::remove_dir_all(&folder);
        String::from(folder.to_str().unwrap())
    };
    let (own, other) = (folder("own-flat"), folder("other-flat"));
    let (mut node, is_new) = open(&own, true);
    assert!(is_new);
    for number in 1..=5 {
        let time = 1_800_000_000 + 12 * number;
        let fees = "fe".repeat(20);
        let raw = to_hex(&transfer(number - 1));
        let parameters = format!(
            "[{{\"timestamp\":\"{time:#x}\",\"prevRandao\":\"{ZERO}\",\
             \"suggestedFeeRecipient\":\"0x{fees}\",\"withdrawals\":[],\
             \"parentBeaconBlockRoot\":\"{ZERO}\",\"slotNumber\":\"{number:#x}\",\
             \"targetGasLimit\":\"0x3938700\"}},[\"{raw}\"]]"
        );
        ask(&mut node, "testing_commitBlockV1", &parameters);
    }
    let wanted = latest(&mut node);
    assert_eq!(wanted.get("number").unwrap().text(), Some("0x5"));
    let expected = witness(&mut node);
    assert!(!expected[2].is_empty());
    drop(node);

    // It is fine after a restart.
    let (mut node, is_new) = open(&own, true);
    assert!(!is_new && node.flat().is_some());
    assert!(latest(&mut node) == wanted);
    assert!(witness(&mut node) == expected);
    assert!(node.take_problems().is_empty());
    drop(node);

    // The one of a chain where the sender has nothing.
    assert!(open(&other, false).1);
    for name in ["base-1", "base-1.filter"] {
        let path = |folder: &str| Path::new(folder).join("flat").join(name);
        std::fs::copy(path(&other), path(&own)).unwrap();
    }
    let (mut node, is_new) = open(&own, true);
    assert!(!is_new && node.flat().is_none());
    assert!(latest(&mut node) == wanted);
    assert!(witness(&mut node) == expected);
    let problems = node.take_problems();
    let reason = "doesn't use the flat state any more: only with it, a block had an error";
    assert!(
        problems.len() == 1 && problems[0].starts_with(reason),
        "{problems:?}"
    );
    assert!(node.take_problems().is_empty());
    drop(node);

    // The next start makes a new one.
    let (mut node, is_new) = open(&own, true);
    assert!(is_new && node.flat().is_some());
    assert!(latest(&mut node) == wanted);
    assert!(witness(&mut node) == expected);
    assert!(node.take_problems().is_empty());
    drop(node);
    for folder in [own, other] {
        std::fs::remove_dir_all(folder).unwrap();
    }
}
