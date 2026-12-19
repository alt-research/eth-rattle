// Blocks in the form in which a program inside of a proof gets them, with their witnesses.
// The answers have to be the same byte for byte, also for messages that were damaged.

use chain::{Config, Rules};
use engine::run_guest;
use json::Json;

use crate::fixture::{bytes, chain_id, config};
use crate::report::{Report, to_hex};

/// Returns how many blocks have such a message.
fn run_one(test: &Json, config: &Config) -> Result<usize, String> {
    let blocks = test.get("blocks").ok_or("no blocks")?.items();
    let mut count = 0;
    for (i, entry) in blocks.iter().enumerate() {
        if entry.get("statelessInputBytes").is_none() {
            continue;
        }
        count += 1;
        let wanted = bytes(entry, "statelessOutputBytes")?;
        let config_of = |id| {
            let mut config = config.clone();
            config.chain_id = id;
            Some(config)
        };
        let found = run_guest(config_of, &bytes(entry, "statelessInputBytes")?);
        if found != wanted {
            let (found, wanted) = (to_hex(&found), to_hex(&wanted));
            return Err(format!("block {i} gives {found} and not {wanted}"));
        }
    }
    Ok(count)
}

pub fn run(contents: &Json, bogota: Rules, report: &mut Report) {
    for (name, test) in contents.members() {
        let network = match (test.get("network"), test.get("blocks")) {
            (Some(Json::Text(network)), Some(_)) => network,
            _ => {
                report.skip("not a blockchain test");
                continue;
            }
        };
        let mut config = match config(test, network, bogota) {
            Some(config) => config,
            None => {
                report.skip(&format!("network {network}"));
                continue;
            }
        };
        match chain_id(test) {
            Ok(id) => config.chain_id = id,
            Err(why) => {
                report.check(name, Err(why));
                continue;
            }
        }
        match run_one(test, &config) {
            Ok(0) => report.skip("no block with a message"),
            Ok(_) => report.check(name, Ok(())),
            Err(why) => report.check(name, Err(why)),
        }
    }
}
