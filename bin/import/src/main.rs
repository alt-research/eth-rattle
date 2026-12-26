// Runs a chain of blocks from a file on top of a genesis file, and checks
// each block against its header.
//
//     import GENESIS.json CHAIN.rlp
//
// The second file holds encoded blocks one after another, as geth's `export`
// writes them.

use chain::execute_block;
use rlp::Reader;

fn hex(bytes: &[u8]) -> String {
    let mut out = String::from("0x");
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn read(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|error| format!("{path}: {error}"))
}

fn run(genesis_path: &str, chain_path: &str) -> Result<(), String> {
    let text = read(genesis_path)?;
    let file = json::parse(&text)
        .map_err(|error| format!("{genesis_path}: not valid JSON at byte {}", error.0))?;
    let (config, mut head) =
        genesis::read(&file).map_err(|error| format!("{genesis_path}: {error}"))?;
    println!("genesis {}", hex(&head.header.hash));

    let bytes = read(chain_path)?;
    let mut blocks = Reader::new(&bytes);
    let mut count = 0;
    let mut gas = 0;
    let mut problem = None;
    while !blocks.is_empty() && problem.is_none() {
        let number = head.header.number + 1;
        match blocks.raw() {
            Ok(block) => match execute_block(&config, &head, block) {
                Ok(next) => {
                    gas += next.header.gas_used;
                    count += 1;
                    head = next;
                    head.settle();
                }
                Err(error) => problem = Some(format!("block {number}: {error:?}")),
            },
            Err(error) => problem = Some(format!("block {number}: {error:?}")),
        }
    }
    println!(
        "{count} blocks with {gas} gas are valid, up to {} {}",
        head.header.number,
        hex(&head.header.hash)
    );
    match problem {
        Some(problem) => Err(problem),
        None => Ok(()),
    }
}

fn main() {
    let arguments: Vec<String> = std::env::args().collect();
    if arguments.len() != 3 {
        eprintln!("usage: import GENESIS.json CHAIN.rlp");
        std::process::exit(2);
    }
    if let Err(error) = run(&arguments[1], &arguments[2]) {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
