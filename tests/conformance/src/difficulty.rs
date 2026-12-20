// Difficulty tests: what the difficulty of a block before the merge has to be.

use chain::{Header, NO_OMMERS, Rules, next_difficulty};
use json::Json;

use crate::fixture::{number, rules, small};
use crate::report::{Report, to_hex};

fn run_one(rules: &Rules, test: &Json) -> Result<(), String> {
    let number_of_block = small(test, "currentBlockNumber")?;
    let mut parent = Header {
        number: number_of_block.checked_sub(1).ok_or("a first block")?,
        timestamp: small(test, "parentTimestamp")?,
        difficulty: number(test, "parentDifficulty")?,
        ommers_hash: NO_OMMERS,
        ..Header::default()
    };
    if small(test, "parentUncles")? != 0 {
        parent.ommers_hash = [1; 32];
    }
    let found = next_difficulty(&parent, small(test, "currentTimestamp")?, rules);
    let expected = number(test, "currentDifficulty")?;
    if found != Some(expected) {
        let found = found.unwrap_or(u256::ZERO);
        return Err(format!("it is {}", to_hex(&found.to_be_bytes())));
    }
    Ok(())
}

pub fn run(contents: &Json, report: &mut Report) {
    for (_, file) in contents.members() {
        for (fork, tests) in file.members() {
            if fork == "_info" {
                continue;
            }
            match rules(fork, Rules::BOGOTA1) {
                Some(rules) => {
                    for (name, test) in tests.members() {
                        report.check(&format!("{name} {fork}"), run_one(&rules, test));
                    }
                }
                None => report.skip(&format!("fork {fork}")),
            }
        }
    }
}
