// The headers of a witness need no trust: each has to have the hash that the next one names, and
// nothing that this hash doesn't cover may count.

use std::process::Command;

use chain::{Header, NO_OMMERS, Rules, encode_block, next_base_fee};
use hashes::keccak256;
use json::to_hex;
use trie::EMPTY_ROOT;
use u256::U256;

/// When mainnet got Cancun, and with it blobs.
const CANCUN: u64 = 1_710_338_135;
/// How much blob gas a block aims at.
const TARGET: u64 = 393_216;

/// An empty block of an empty state.
fn header() -> Header {
    Header {
        ommers_hash: NO_OMMERS,
        state_root: EMPTY_ROOT,
        transactions_root: EMPTY_ROOT,
        receipts_root: EMPTY_ROOT,
        withdrawals_root: EMPTY_ROOT,
        logs_bloom: vec![0; 256],
        nonce: vec![0; 8],
        gas_limit: 30_000_000,
        number: 19_426_586,
        timestamp: CANCUN - 12,
        base_fee: U256::from_u64(1_000_000_000),
        ..Header::default()
    }
}

/// The last header before blobs in the form of `eth_getBlockByNumber`, with something more.
fn parent(more: &str) -> String {
    let header = header();
    let hash = |hash: &[u8]| to_hex(hash);
    format!(
        r#"{{"parentHash":"{}","sha3Uncles":"{}","miner":"{}","stateRoot":"{}",
        "transactionsRoot":"{}","receiptsRoot":"{}","logsBloom":"{}","difficulty":"0x0",
        "number":"{:#x}","gasLimit":"{:#x}","gasUsed":"0x0","timestamp":"{:#x}",
        "extraData":"0x","mixHash":"{}","nonce":"{}","baseFeePerGas":"0x3b9aca00",
        "withdrawalsRoot":"{}"{more}}}"#,
        hash(&header.parent_hash),
        hash(&header.ommers_hash),
        hash(&header.coinbase),
        hash(&header.state_root),
        hash(&header.transactions_root),
        hash(&header.receipts_root),
        hash(&header.logs_bloom),
        header.number,
        header.gas_limit,
        header.timestamp,
        hash(&header.prev_randao),
        hash(&header.nonce),
        hash(&header.withdrawals_root),
    )
}

/// What the program says of the first block with blobs.
fn fixture(name: &str, excess: u64, parent: &str) -> String {
    let before = header();
    let next = Header {
        parent_hash: keccak256(&before.encode(Rules::SHANGHAI.fork)),
        number: before.number + 1,
        timestamp: CANCUN,
        base_fee: next_base_fee(&before).unwrap(),
        excess_blob_gas: excess,
        ..before
    };
    let none: [Vec<u8>; 0] = [];
    let block = encode_block(&next.encode(Rules::CANCUN.fork), &none, Some(&[]));
    let text = format!(
        r#"{{"block":"{}","witness":{{"headers":[{parent}],"codes":[],"state":[]}}}}"#,
        to_hex(&block)
    );
    let path = format!("{}/{name}.json", env!("CARGO_TARGET_TMPDIR"));
    std::fs::write(&path, text).unwrap();
    path
}

fn check(name: &str, excess: u64, parent: &str) -> String {
    let path = fixture(name, excess, parent);
    let done = Command::new(env!("CARGO_BIN_EXE_stateless"))
        .arg(&path)
        .output()
        .unwrap();
    String::from_utf8(done.stdout).unwrap()
}

#[test]
fn a_header_has_only_what_its_hash_covers() {
    let lie = format!(
        r#","excessBlobGas":"0x0","blobGasUsed":"{:#x}""#,
        2 * TARGET
    );
    for (name, more) in [("true", ""), ("made-up", lie.as_str())] {
        let parent = parent(more);
        let right = check(&format!("{name}-right"), 0, &parent);
        assert!(right.contains("is valid"), "{name}: {right}");
        let wrong = check(&format!("{name}-wrong"), TARGET, &parent);
        assert!(wrong.contains("ExcessBlobGas"), "{name}: {wrong}");
    }
}

/// The block is right, but whoever made the witness chose another header.
#[test]
fn a_witness_for_another_parent_says_nothing_about_a_block() {
    let parent = parent("");
    let other = parent.replacen("\"gasUsed\":\"0x0\"", "\"gasUsed\":\"0x1\"", 1);
    assert_ne!(other, parent);
    let found = check("other-parent", 0, &other);
    assert!(found.contains("can't be checked"), "{found}");
}

#[test]
fn report_checks_the_input_and_exposes_replayed_roots() {
    let path = fixture("report", 0, &parent(""));
    let run = |code| {
        let out = Command::new(env!("CARGO_BIN_EXE_stateless"))
            .args(["--report", &path])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(code));
        json::parse(&out.stdout).unwrap()
    };
    let result = run(0);
    assert_eq!(result.get("status").unwrap().text(), Some("valid"));
    for field in ["parentStateRoot", "stateRoot", "receiptsRoot"] {
        assert_eq!(result.get(field).unwrap().bytes().unwrap(), EMPTY_ROOT);
    }
    let original = std::fs::read_to_string(&path).unwrap();
    // A valid leaf with an extra eight-byte position. Unused input must
    // also be checked, even though the block itself would still run.
    let extra = original.replace(r#""state":[]"#, r#""state":["0xc220010100000000000000"]"#);
    std::fs::write(&path, extra).unwrap();
    assert_eq!(run(1).get("status").unwrap().text(), Some("malformed"));
    let wrong = parent("").replacen(r#""gasUsed":"0x0""#, r#""gasUsed":"0x1""#, 1);
    fixture("report", 0, &wrong);
    assert_eq!(run(1).get("status").unwrap().text(), Some("wrong_parent"));
    fixture("report", TARGET, &parent(""));
    assert_eq!(run(1).get("status").unwrap().text(), Some("invalid"));
}
