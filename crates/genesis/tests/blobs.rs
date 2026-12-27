// How many blobs a block can have, for networks that don't have all forks of mainnet.

use evm::Fork;

/// The fork, the target and the most blobs at a time.
fn blobs(times: &str, schedule: &str, time: u64) -> (Fork, u64, u64) {
    let text = format!(
        r#"{{"config": {{"chainId": 7, "terminalTotalDifficulty": 0, "shanghaiTime": 0,
        "cancunTime": 0, "pragueTime": 0, {times}, "blobSchedule": {{{schedule}}}}},
        "alloc": {{}}}}"#
    );
    let file = json::parse(text.as_bytes()).unwrap();
    let (config, _) = genesis::read(&file).unwrap();
    let rules = config.rules_at(time).unwrap();
    (rules.fork, rules.blob_target, rules.blob_max)
}

const PRAGUE: &str = r#""prague": {"target": 4, "max": 8, "baseFeeUpdateFraction": 5007716}"#;

/// Since EIP-7892, Osaka and the forks after it leave the blobs as they were.
#[test]
fn a_fork_takes_over_the_blobs_of_the_one_before() {
    let times = r#""osakaTime": 10, "amsterdamTime": 20, "bogotaTime": 30"#;
    assert_eq!(blobs(times, PRAGUE, 10), (Fork::Osaka, 4, 8));
    assert_eq!(blobs(times, PRAGUE, 20), (Fork::Amsterdam, 4, 8));
    assert_eq!(blobs(times, PRAGUE, 30), (Fork::Bogota1, 4, 8));
    // Without any numbers, it has those of Prague on mainnet.
    assert_eq!(blobs(times, "", 20), (Fork::Amsterdam, 6, 9));
}

#[test]
fn a_fork_for_blobs_or_a_file_can_change_them() {
    let times = r#""osakaTime": 0, "bpo1Time": 10, "amsterdamTime": 20"#;
    assert_eq!(blobs(times, PRAGUE, 0), (Fork::Osaka, 4, 8));
    assert_eq!(blobs(times, PRAGUE, 20), (Fork::Amsterdam, 10, 15));
    let more = format!(
        r#"{PRAGUE}, "amsterdam": {{"target": 2, "max": 3, "baseFeeUpdateFraction": 5007716}}"#
    );
    assert_eq!(blobs(times, &more, 20), (Fork::Amsterdam, 2, 3));
}

/// Later forks for blobs keep the other rules, and a file has to say their numbers.
#[test]
fn later_forks_for_blobs() {
    let times = r#""osakaTime": 0, "amsterdamTime": 10, "bpo3Time": 20, "bpo5Time": 30"#;
    let third = r#""bpo3": {"target": 20, "max": 30, "baseFeeUpdateFraction": 9007716}"#;
    let all = format!(r#"{third}, "bpo5": {{"target": 1, "max": 2, "baseFeeUpdateFraction": 9}}"#);
    assert_eq!(blobs(times, &all, 19), (Fork::Amsterdam, 6, 9));
    assert_eq!(blobs(times, &all, 20), (Fork::Amsterdam, 20, 30));
    assert_eq!(blobs(times, &all, 30), (Fork::Amsterdam, 1, 2));
    assert!(!is_taken(r#""osakaTime": 0, "bpo3Time": 20"#, ""));
}

/// What `genesis::read` says about a network with Osaka and these numbers.
fn is_taken(times: &str, blobs: &str) -> bool {
    let text = format!(
        r#"{{"config": {{"chainId": 7, "terminalTotalDifficulty": 0, "shanghaiTime": 0,
        "cancunTime": 0, "pragueTime": 0, {times},
        "blobSchedule": {{"osaka": {{{blobs}}}}}}}, "alloc": {{}}}}"#
    );
    genesis::read(&json::parse(text.as_bytes()).unwrap()).is_ok()
}

/// With these numbers, the price of a block's blobs would be a division by zero or below it.
#[test]
fn numbers_that_give_no_price_are_refused() {
    let osaka = r#""osakaTime": 0"#;
    assert!(is_taken(osaka, r#""target": 6, "max": 6"#));
    assert!(is_taken(osaka, r#""target": 0, "max": 1"#));
    assert!(!is_taken(osaka, r#""target": 0, "max": 0"#));
    assert!(!is_taken(osaka, r#""target": 7, "max": 6"#));
    assert!(!is_taken(osaka, r#""baseFeeUpdateFraction": 0"#));
    assert!(!is_taken(osaka, r#""max": 18446744073709551615"#));
}

#[test]
fn forks_have_to_be_in_order() {
    assert!(is_taken(r#""osakaTime": 10, "bpo1Time": 10"#, ""));
    assert!(!is_taken(r#""osakaTime": 10, "bpo1Time": 9"#, ""));
    assert!(!is_taken(r#""osakaTime": 10, "amsterdamTime": 9"#, ""));
}
