// Transaction tests: single transactions that can be judged without a state,
// most of which aren't valid.

use chain::{Error, Rules, Transaction, TransactionError, check_alone, transaction_hash};
use json::Json;

use crate::fixture::{address, bytes, hash, rules, small};
use crate::reasons;
use crate::report::{Report, to_hex};

/// The transaction with its intrinsic gas. The tests are for mainnet's chain id.
fn read(rules: &Rules, encoded: &[u8]) -> Result<(Transaction, u64), TransactionError> {
    let transaction = Transaction::decode(encoded, rules.fork)?;
    if transaction.chain_id.is_some_and(|id| id != 1) {
        return Err(TransactionError::ChainId);
    }
    let (gas, _) = check_alone(rules, &transaction)?;
    Ok((transaction, gas))
}

fn run_one(rules: &Rules, encoded: &[u8], expected: &Json) -> Result<(), String> {
    let reason = expected.get("exception").and_then(Json::text);
    let (transaction, gas) = match (read(rules, encoded), reason) {
        (Ok(_), Some(reason)) => return Err(format!("valid, but expected {reason}")),
        (Err(error), None) => return Err(format!("invalid by {error:?}")),
        (Err(error), Some(reason)) => return reasons::check(reason, &Error::Transaction(0, error)),
        (Ok(found), None) => found,
    };
    if transaction.sender != address(expected, "sender")? {
        return Err(format!("the sender is {}", to_hex(&transaction.sender)));
    }
    if gas != small(expected, "intrinsicGas")? {
        return Err(format!("the intrinsic gas is {gas}"));
    }
    let found = transaction_hash(encoded, rules.fork);
    if found != hash(expected, "hash")? {
        return Err(format!("the hash is {}", to_hex(&found)));
    }
    Ok(())
}

pub fn run(contents: &Json, bogota: Rules, report: &mut Report) {
    for (name, test) in contents.members() {
        let results = match test.get("result") {
            Some(results) => results,
            None => {
                report.skip("not a transaction test");
                continue;
            }
        };
        for (fork, expected) in results.members() {
            match rules(fork, bogota) {
                Some(rules) => {
                    let result = bytes(test, "txbytes")
                        .and_then(|encoded| run_one(&rules, &encoded, expected));
                    report.check(&format!("{name} {fork}"), result);
                }
                None => report.skip(&format!("fork {fork}")),
            }
        }
    }
}
