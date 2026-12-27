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
