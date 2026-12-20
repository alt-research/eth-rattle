// The precompiled contracts, with their gas.

use std::path::Path;

use evm::{Fork, run_precompile};
use json::Json;

use crate::report::{Report, to_hex};

/// Which contract a name stands for, and the rules to run it by. The file says
/// which fork its gas is from, if it says anything.
fn contract_of(name: &str, fork: &str) -> Option<(u16, Fork)> {
    // Before Istanbul the same contracts cost more.
    let curve_fork = if fork == "byzantium" {
        Fork::Byzantium
    } else {
        Fork::Osaka
    };
    Some(match name {
        "ecrecover" => (0x01, Fork::Osaka),
        "sha256" => (0x02, Fork::Osaka),
        "ripemd" => (0x03, Fork::Osaka),
        "identity" => (0x04, Fork::Osaka),
        "modexp_eip2565" => (0x05, Fork::Prague),
        "modexp_eip7883" => (0x05, Fork::Osaka),
        "modexp" if fork == "berlin" => (0x05, Fork::Prague),
        "modexp" if fork == "osaka" => (0x05, Fork::Osaka),
        "modexp" => (0x05, Fork::Byzantium),
        "bn256add" => (0x06, curve_fork),
        "bn256mul" | "bn256scalarmul" => (0x07, curve_fork),
        "ecpairing" | "bn256pairing" => (0x08, curve_fork),
        "blake2f" => (0x09, Fork::Osaka),
        "pointevaluation" => (0x0a, Fork::Osaka),
        "blsg1add" => (0x0b, Fork::Osaka),
        "blsg1mul" | "blsg1multiexp" => (0x0c, Fork::Osaka),
        "blsg2add" => (0x0d, Fork::Osaka),
        "blsg2mul" | "blsg2multiexp" => (0x0e, Fork::Osaka),
        "blspairing" => (0x0f, Fork::Osaka),
        "blsmapg1" => (0x10, Fork::Osaka),
        "blsmapg2" => (0x11, Fork::Osaka),
        "p256verify" => (0x100, Fork::Osaka),
        _ => return None,
    })
}

fn run_one(number: u16, fork: Fork, test: &Json) -> Result<(), String> {
    let mut address = [0u8; 20];
    address[18] = (number >> 8) as u8;
    address[19] = number as u8;
    let input = test.get("Input").and_then(Json::bytes).ok_or("no input")?;
    let gas = 100_000_000u64;
    let result = run_precompile(fork, &address, &input, gas);
    if test.get("ExpectedError").is_some() {
        return match result {
            Ok(_) => Err("succeeded, but should have failed".to_string()),
            Err(_) => Ok(()),
        };
    }
    let (left, output) = result.map_err(|_| "failed".to_string())?;
    let expected = test.get("Expected").and_then(Json::bytes);
    let expected = expected.ok_or("no expected output")?;
    if output != expected {
        return Err(format!(
            "expected {}, got {}",
            to_hex(&expected),
            to_hex(&output)
        ));
    }
    if let Some(Json::Number(cost)) = test.get("Gas") {
        let used = (gas - left).to_string();
        if &used != cost {
            return Err(format!("expected {cost} gas, used {used}"));
        }
    }
    Ok(())
}

/// Runs a file of geth's, which is a list of tests with the contract in the
/// file's name, or of nimbus's, which is an object that names it.
pub fn run(file: &Path, contents: &Json, report: &mut Report) {
    let stem = file.file_stem().and_then(|stem| stem.to_str());
    let stem = stem.unwrap_or("").trim_start_matches("fail-");
    let member = |name: &str| contents.get(name).and_then(Json::text);
    let name = member("func").unwrap_or(stem).to_lowercase();
    let fork = member("fork").unwrap_or("").to_lowercase();
    let (number, fork) = match contract_of(&name, &fork) {
        Some(contract) => contract,
        None => return report.skip("no such contract"),
    };
    let tests = contents.get("data").unwrap_or(contents);
    for test in tests.items() {
        let name = test.get("Name").and_then(Json::text).unwrap_or("");
        report.check(name, run_one(number, fork, test));
    }
}
