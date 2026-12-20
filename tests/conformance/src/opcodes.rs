// Instructions with two arguments, run in a small contract.

use std::collections::BTreeMap;
use std::path::Path;

use evm::{Block, Evm, Fork, Meter, State, Transaction};
use json::Json;

use crate::report::{Report, to_hex};

const NAMES: [(&str, u8); 21] = [
    ("add", 0x01),
    ("mul", 0x02),
    ("sub", 0x03),
    ("div", 0x04),
    ("sdiv", 0x05),
    ("mod", 0x06),
    ("smod", 0x07),
    ("exp", 0x0a),
    ("signext", 0x0b),
    ("lt", 0x10),
    ("gt", 0x11),
    ("slt", 0x12),
    ("sgt", 0x13),
    ("eq", 0x14),
    ("and", 0x16),
    ("or", 0x17),
    ("xor", 0x18),
    ("byte", 0x1a),
    ("shl", 0x1b),
    ("shr", 0x1c),
    ("sar", 0x1d),
];

fn opcode_of(file: &Path) -> Option<u8> {
    let stem = file.file_stem()?.to_str()?;
    let name = stem.strip_prefix("testcases_")?;
    for (known, op) in NAMES {
        if known == name {
            return Some(op);
        }
    }
    None
}

fn word(test: &Json, name: &str) -> Vec<u8> {
    let bytes = test.get(name).and_then(Json::bytes).unwrap_or_default();
    let mut out = vec![0u8; 32];
    let start = 32 - bytes.len();
    out[start..].copy_from_slice(&bytes);
    out
}

fn run_one(op: u8, test: &Json) -> Result<(), String> {
    let mut code = vec![0x7f];
    code.extend(word(test, "X"));
    code.push(0x7f);
    code.extend(word(test, "Y"));
    // PUSH0 MSTORE MSIZE PUSH0 RETURN
    code.extend([op, 0x5f, 0x52, 0x59, 0x5f, 0xf3]);
    let address = [0x11; 20];
    let mut state = State::new();
    state.insert_account(address, 1, u256::ZERO, code, BTreeMap::new());
    let block = Block {
        chain_id: 1,
        number: 1,
        timestamp: 1,
        coinbase: [0; 20],
        gas_limit: 30_000_000,
        base_fee: u256::ZERO,
        prev_randao: [0; 32],
        blob_base_fee: u256::ONE,
        slot_number: 0,
        hashes: Vec::new(),
        has_all_hashes: false,
    };
    let transaction = Transaction {
        origin: [0x22; 20],
        gas_price: u256::ZERO,
        blob_hashes: Vec::new(),
    };
    let outcome = Evm {
        state: &mut state,
        block: &block,
        transaction: &transaction,
        fork: Fork::Osaka,
        frames: None,
    }
    .call(
        [0x22; 20],
        address,
        u256::ZERO,
        Vec::new(),
        Meter::new(100_000, 0),
        false,
    )
    .map_err(|_| "it didn't start")?;
    let expected = word(test, "Expected");
    if !outcome.success || outcome.output != expected {
        return Err(format!(
            "expected {}, got {}",
            to_hex(&expected),
            to_hex(&outcome.output)
        ));
    }
    Ok(())
}

pub fn run(file: &Path, contents: &Json, report: &mut Report) {
    let op = match opcode_of(file) {
        Some(op) => op,
        None => return report.skip("not a file of opcode tests"),
    };
    for (i, test) in contents.items().iter().enumerate() {
        report.check(&format!("case {i}"), run_one(op, test));
    }
}
