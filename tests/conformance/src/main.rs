// Runs official test vectors and prints what fails.
//
//     conformance KIND [--hegota-devnet-0 | --eip-8288] [--flat | --compare-flat] PATH...
//
// KIND is `state`, `blockchain`, `engine`, `reorg`, `transaction` or `difficulty`,
// for the tests that Ethereum's clients share, or `opcodes` or `precompiles`, for
// the files in geth's core/vm/testdata. A path can be a file or a folder. Tests
// for Bogota are run with the rules of the test network hegota-devnet-1, or with
// those of the one before it, or with EIP-8288 on top. The kind `witness` is for blockchain tests too, and runs
// each valid block again from nothing but the parts of the state that it needs. So is
// `together`, which runs the transactions of each valid block at the same time, by its
// access list, and then by lists with something wrong. `build` makes each valid block again
// from its transactions, as for a validator, and `own` checks that a block with as many of
// them as fit is ready in time. The kind
// `guest` is for those that have such parts with them (the releases `tests-zkevm`).
//
// With `--flat`, blocks and transactions read the state from a flat one, which is made from
// what each test begins with. With `--compare-flat` they read it from the tries too, and a
// test fails if there is any difference.
//
//     conformance rpc FOLDER
//
// Sends the recorded requests of https://github.com/ethereum/execution-apis. The
// folder is its `tests`.

mod blockchain;
mod difficulty;
mod fixture;
mod flat;
mod guest;
mod opcodes;
mod payloads;
mod precompiles;
mod reasons;
mod reorg;
mod report;
mod requests;
mod state;
mod together;
mod transaction;

use std::path::{Path, PathBuf};

use chain::Rules;
use json::{Json, parse};

use crate::blockchain::Then;
use crate::report::Report;

/// All JSON files under a path, in order.
fn find(path: &Path, found: &mut Vec<PathBuf>) {
    if !path.is_dir() {
        found.push(path.to_path_buf());
        return;
    }
    let mut entries = Vec::new();
    if let Ok(list) = std::fs::read_dir(path) {
        for entry in list.flatten() {
            entries.push(entry.path());
        }
    }
    entries.sort();
    for entry in entries {
        if entry.is_dir() || entry.extension().is_some_and(|name| name == "json") {
            find(&entry, found);
        }
    }
}

fn load(path: &Path) -> Result<Json, String> {
    let text = match std::fs::read(path) {
        Ok(text) => text,
        Err(error) => return Err(format!("can't be read: {error}")),
    };
    parse(&text).map_err(|error| format!("isn't valid JSON at byte {}", error.0))
}

fn main() {
    let arguments: Vec<String> = std::env::args().collect();
    if arguments.len() < 3 {
        eprintln!(
            "usage: conformance KIND [--hegota-devnet-0 | --eip-8288] [--flat | --compare-flat] PATH...\n\
             KIND: state, blockchain, witness, together, build, own, guest, engine, reorg,\n\
             transaction, difficulty, opcodes or precompiles\n\
             or: conformance rpc FOLDER"
        );
        std::process::exit(2);
    }
    let mut bogota = Rules::BOGOTA1;
    let mut paths = &arguments[2..];
    if paths[0] == "--hegota-devnet-0" {
        bogota = Rules::BOGOTA;
        paths = &paths[1..];
    } else if paths[0] == "--eip-8288" {
        bogota = Rules::BOGOTA8288;
        paths = &paths[1..];
    }
    if paths.first().is_some_and(|option| flat::choose(option)) {
        paths = &paths[1..];
    }
    let mut report = Report::new();
    if arguments[1] == "rpc" {
        requests::run(Path::new(&paths[0]), &mut report);
        if !report.finish() {
            std::process::exit(1);
        }
        return;
    }
    let mut files = Vec::new();
    for path in paths {
        find(Path::new(path), &mut files);
    }
    for file in &files {
        report.enter(file);
        let contents = match load(file) {
            Ok(contents) => contents,
            Err(error) => {
                report.fail("", &error);
                continue;
            }
        };
        match arguments[1].as_str() {
            "state" => state::run(&contents, bogota, &mut report),
            "blockchain" => blockchain::run(&contents, bogota, Then::Nothing, &mut report),
            "build" => blockchain::run(&contents, bogota, Then::Build, &mut report),
            "own" => blockchain::run(&contents, bogota, Then::BuildInTime, &mut report),
            "together" => blockchain::run(&contents, bogota, Then::Together, &mut report),
            "witness" => blockchain::run(&contents, bogota, Then::Witness, &mut report),
            "engine" => payloads::run(&contents, bogota, &mut report),
            "guest" => guest::run(&contents, bogota, &mut report),
            "reorg" => reorg::run(&contents, bogota, &mut report),
            "transaction" => transaction::run(&contents, bogota, &mut report),
            "opcodes" => opcodes::run(file, &contents, &mut report),
            "difficulty" => difficulty::run(&contents, &mut report),
            "precompiles" => precompiles::run(file, &contents, &mut report),
            _ => {
                eprintln!("unknown kind: {}", arguments[1]);
                std::process::exit(2);
            }
        }
    }
    flat::show();
    if !report.finish() {
        std::process::exit(1);
    }
}
